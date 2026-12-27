// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Parameters of the Logos layer, including the values the spec leaves [OPEN].
//!
//! Nothing here reads a clock: every window is counted in Methalox block heights (spec 6.3).

use crate::record::DEMIURGE_SIZE;
use methalox_lampstand::{LampId, LAMP_COUNT};

/// Minimum notice for a lamp switch change, in blocks (brief section 10, spec 6.2).
pub const LAMP_SWITCH_NOTICE_BLOCKS: u64 = 10_000;

/// Logos parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogosParams {
    /// Avatars per Demiurge. Always [`DEMIURGE_SIZE`] in production; tests may use a small value.
    pub demiurge_size: u64,
    /// Wait window W_l per lamp, in block heights after the record became FILLED (spec 6.3).
    /// [OPEN]: the founder has not set W_l; the spec only proposes "normal time to finality plus
    /// about an hour". There is deliberately no default.
    pub wait_window_blocks: [u64; LAMP_COUNT],
    /// Notice required before a lamp switch change activates, in blocks. The rule is at least
    /// [`LAMP_SWITCH_NOTICE_BLOCKS`]; a smaller value is rejected by [`LogosParams::validate`].
    pub switch_notice_blocks: u64,
    /// Rolling-checkpoint interval in blocks. [OPEN] (spec 6.6 says "every few minutes").
    /// `None` means rolling checkpoints are off.
    pub checkpoint_interval_blocks: Option<u64>,
}

/// Why a parameter set is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamsError {
    /// Demiurge size is zero.
    ZeroDemiurgeSize,
    /// A wait window is zero.
    ZeroWaitWindow(LampId),
    /// Switch notice below 10,000 blocks.
    SwitchNoticeTooShort,
    /// Checkpoint interval is zero.
    ZeroCheckpointInterval,
}

impl LogosParams {
    /// Production parameters with the given per-lamp wait windows (W_l is [OPEN], so the caller
    /// must supply it).
    pub fn production(wait_window_blocks: [u64; LAMP_COUNT]) -> Self {
        LogosParams {
            demiurge_size: DEMIURGE_SIZE,
            wait_window_blocks,
            switch_notice_blocks: LAMP_SWITCH_NOTICE_BLOCKS,
            checkpoint_interval_blocks: None,
        }
    }

    /// Test parameters with a small Demiurge size.
    pub fn small_for_tests(demiurge_size: u64, wait_window_blocks: [u64; LAMP_COUNT]) -> Self {
        LogosParams {
            demiurge_size,
            ..LogosParams::production(wait_window_blocks)
        }
    }

    /// Wait window of one lamp, in blocks.
    pub fn wait_window(&self, lamp: LampId) -> u64 {
        self.wait_window_blocks[lamp.index()]
    }

    /// Check the parameters.
    pub fn validate(&self) -> Result<(), ParamsError> {
        if self.demiurge_size == 0 {
            return Err(ParamsError::ZeroDemiurgeSize);
        }
        for l in LampId::ALL {
            if self.wait_window(l) == 0 {
                return Err(ParamsError::ZeroWaitWindow(l));
            }
        }
        if self.switch_notice_blocks < LAMP_SWITCH_NOTICE_BLOCKS {
            return Err(ParamsError::SwitchNoticeTooShort);
        }
        if self.checkpoint_interval_blocks == Some(0) {
            return Err(ParamsError::ZeroCheckpointInterval);
        }
        Ok(())
    }
}
// יְהֹוָה יִרְאֶה
