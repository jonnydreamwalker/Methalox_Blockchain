// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! The Silver Cord: the link that ties each record to the one before it (brief section 2).
//!
//! Record i carries `silver_cord = SHA-256(SILVER_CORD_DOMAIN || record_hash(record i-1))`.
//! Record 0 carries the zero hash. Because the cord commits to the previous record's hash, any
//! change to the previous record breaks the cord (gate test silver_cord_breaks_on_any_change).
//! Invariant I3 (spec 6.5): record i+1 can't be SEALED unless record i is SEALED, and it commits
//! H(record i).

use crate::record::DemiurgeRecord;
use crate::{sha256, Hash32, ZERO_HASH};

/// Domain of the Silver Cord.
pub const SILVER_CORD_DOMAIN: &[u8] = b"METHALOX-SILVER-CORD-V1";

/// Silver Cord value that commits to a previous record hash.
pub fn cord_of(previous_record_hash: &Hash32) -> Hash32 {
    sha256(&[SILVER_CORD_DOMAIN, previous_record_hash])
}

/// Silver Cord that record `index` must carry, given the previous record (none for index 0).
pub fn expected_cord(index: u64, previous: Option<&DemiurgeRecord>) -> Result<Hash32, CordError> {
    match (index, previous) {
        (0, None) => Ok(ZERO_HASH),
        (0, Some(_)) => Err(CordError::UnexpectedPrevious),
        (_, None) => Err(CordError::MissingPrevious),
        (i, Some(p)) => {
            if p.index.checked_add(1) != Some(i) {
                return Err(CordError::PreviousIndexMismatch);
            }
            Ok(cord_of(&p.record_hash()))
        }
    }
}

/// Check the Silver Cord of `record`.
pub fn check_link(
    record: &DemiurgeRecord,
    previous: Option<&DemiurgeRecord>,
) -> Result<(), CordError> {
    let want = expected_cord(record.index, previous)?;
    if record.silver_cord != want {
        return Err(CordError::CordMismatch);
    }
    Ok(())
}

/// Check a whole chain of records, starting at index 0.
pub fn check_chain(records: &[DemiurgeRecord]) -> Result<(), CordError> {
    for (n, r) in records.iter().enumerate() {
        if r.index != n as u64 {
            return Err(CordError::IndexOutOfOrder);
        }
        let prev = if n == 0 { None } else { Some(&records[n - 1]) };
        check_link(r, prev)?;
    }
    Ok(())
}

/// Why a Silver Cord check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CordError {
    /// Record 0 was given a previous record.
    UnexpectedPrevious,
    /// A record after 0 has no previous record.
    MissingPrevious,
    /// The previous record's index is not one less.
    PreviousIndexMismatch,
    /// The stored cord does not equal the expected cord.
    CordMismatch,
    /// Records are not in index order from 0.
    IndexOutOfOrder,
}
// יְהֹוָה יִרְאֶה
