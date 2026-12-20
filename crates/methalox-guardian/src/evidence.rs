// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Filing evidence: wrap a methalox-bft misbehavior with the reporter that found it.
//!
//! methalox-bft's evidence types carry no reporter today; the 15% reporter share is computed by
//! [`methalox_bft::evidence::slash_split`]. [`FiledEvidence`] keeps the verified evidence together
//! with the reporter address, so whoever submits it on chain can credit that reporter. Filing is
//! advice: this crate cannot submit anything to the chain.

use methalox_bft::evidence::{slash_split, EvidenceError, Misbehavior, OffenceKey, SlashSplit};
use methalox_bft::{Domain, ValidatorId, ValidatorSet};

/// Public account address of the reporter (the same address form the ledger uses).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReporterAddress(pub String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilingError {
    EmptyReporter,
    Evidence(EvidenceError),
}

/// Evidence found by the hound, tagged with its reporter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FiledEvidence {
    pub evidence: Misbehavior,
    pub reporter: ReporterAddress,
}

impl FiledEvidence {
    /// Check the evidence with methalox-bft's own verification and require a reporter.
    pub fn verify(&self, domain: &Domain, set: &ValidatorSet) -> Result<ValidatorId, FilingError> {
        if self.reporter.0.trim().is_empty() {
            return Err(FilingError::EmptyReporter);
        }
        self.evidence
            .verify(domain, set)
            .map_err(FilingError::Evidence)
    }

    pub fn offence_key(&self) -> OffenceKey {
        self.evidence.offence_key()
    }

    /// How a slashed amount would be split (85% treasury, 15% reporter). Informational only.
    pub fn split_preview(slashed: u64) -> SlashSplit {
        slash_split(slashed)
    }
}
// יְהֹוָה יִרְאֶה
