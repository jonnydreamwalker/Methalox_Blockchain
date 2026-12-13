// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Chain storage: the in-memory block store and the on-disk chain state file format
//! (STATE_MAGIC ‖ bincode(PersistedChainState)) with its atomic writer. Moved from the v13.5.1
//! node; struct field order, encoding and error strings unchanged.

use methalox_types::{Block, Transaction};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

/// State file = STATE_MAGIC ‖ bincode(PersistedChainState). Files without it (v11/v12) are refused.
pub const STATE_MAGIC: &[u8] = b"METHALOX-STATE-V13\0";
pub const STATE_FORMAT_VERSION: u32 = 13;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MethaloxChainState {
    /// Schema version for the disk format (STATE_FORMAT_VERSION)
    pub format_version: u32,
    pub chain_id: String,
    pub blocks: Vec<Block>,
    pub balances: HashMap<String, HashMap<String, (u64, u64)>>,
    pub treasury: HashMap<String, u64>,
    pub xsx_circulating: u64,
    pub tx_pool: Vec<Transaction>,
    /// Validator IDs (ML-DSA-44 account addresses)
    pub validators: HashSet<String>,
    pub staked: HashMap<String, u64>,
    /// validator ID -> ML-DSA-44 block-signing public key hex
    pub validator_keys: HashMap<String, String>,
    /// Founder ML-DSA-44 public key hex (genesis; fee rake goes to its account address)
    pub founder_pubkey: String,
    pub vrf_public_keys: HashMap<String, Vec<u8>>,
    pub node_vrf_public_bytes: Vec<u8>,
}

/// On-disk chain state (after STATE_MAGIC): the chain snapshot plus the private-anchor index.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PersistedChainState {
    pub base: MethaloxChainState,
    pub format_version: u32,
    pub anchored_private_txs: HashSet<(String, String)>,
}

/// Block storage: the canonical chain plus non-canonical side blocks (memory only).
pub struct ChainStore {
    pub blocks: Vec<Block>,
    /// Non-canonical blocks by hash (memory only)
    pub side_blocks: HashMap<String, Block>,
}

#[derive(Debug)]
pub enum StateFileError {
    /// No STATE_MAGIC header: a v11/v12 (methalox-v11) or unrelated file.
    Foreign,
    /// Header present but the body does not decode.
    Corrupt(String),
}

pub fn encode_state_file(state: &PersistedChainState) -> Result<Vec<u8>, String> {
    let body = bincode::serialize(state)
        .map_err(|error| format!("chain state serialization failed: {error}"))?;
    let mut out = Vec::with_capacity(STATE_MAGIC.len() + body.len());
    out.extend_from_slice(STATE_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_state_file(data: &[u8]) -> Result<PersistedChainState, StateFileError> {
    let body = data
        .strip_prefix(STATE_MAGIC)
        .ok_or(StateFileError::Foreign)?;
    bincode::deserialize(body).map_err(|e| StateFileError::Corrupt(e.to_string()))
}

/// Write an encoded state file atomically: tmp file (0600), fsync, rename over path, fsync dir.
/// On failure the tmp file is removed and the prior state file is left in place.
pub fn write_state_file_atomic(path: &Path, tmp: &Path, encoded: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|error| {
            format!(
                "cannot create chain-state directory {}: {error}",
                parent.display()
            )
        })?;
    }
    let write_result = (|| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(tmp)?;
        file.write_all(encoded)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(tmp, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(tmp, path)?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            OpenOptions::new().read(true).open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    match write_result {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(tmp);
            Err(format!(
                "atomic chain-state save failed; prior state file should remain intact: {error}"
            ))
        }
    }
}

// יְהֹוָה יִרְאֶה
