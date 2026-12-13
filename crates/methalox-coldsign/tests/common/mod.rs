// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Shared test support: building transactions for an emulated device's key, a canned device that
//! replays recorded response bytes (so response tampering and replay need no new signatures), and
//! a wire-layout helper that knows where each request field sits.
#![allow(dead_code)]

use methalox_coldsign::emulator::{EmulatedDevice, EmulatorConfig};
use methalox_coldsign::*;
use methalox_types::{Transaction, TransactionKind};

pub const RECIPIENT: &str = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12";

pub fn transfer_for(keys: &DevicePublicKeys, to: &str, amount: u64, nonce: u64) -> Transaction {
    Transaction {
        from: keys.address(),
        public_key: keys.account_public_key(),
        to: to.to_string(),
        amount,
        kind: TransactionKind::Transfer,
        signature: Vec::new(),
        timestamp: 1_700_000_000,
        nonce,
        commitment: String::new(),
        blinding_factor: 0,
        asset: "XSX".to_string(),
    }
}

pub fn device(with_slh: bool) -> EmulatedDevice {
    EmulatedDevice::new(EmulatorConfig {
        with_slh_dsa: with_slh,
        ..EmulatorConfig::default()
    })
}

pub fn default_keys(dev: &EmulatedDevice) -> DevicePublicKeys {
    dev.public_keys_now()
}

/// A device that answers every sign call with fixed response bytes.
pub struct Canned {
    pub caps: DeviceCapabilities,
    pub keys: DevicePublicKeys,
    pub response: Vec<u8>,
    pub sign_calls: usize,
}

impl Canned {
    /// A canned device that reports `keys` and advertises both algorithms.
    pub fn with_keys(keys: DevicePublicKeys, response: Vec<u8>) -> Self {
        Canned {
            caps: DeviceCapabilities {
                firmware_version: FirmwareVersion {
                    major: 0,
                    minor: 0,
                    patch: 1,
                },
                envelope_version: ENVELOPE_VERSION,
                algorithms: vec![Algorithm::MlDsa44, Algorithm::SlhDsaSha2_192s],
                max_message_bytes: MAX_REQUEST_BYTES as u32,
            },
            keys,
            response,
            sign_calls: 0,
        }
    }

    pub fn from_device(dev: &mut EmulatedDevice, response: Vec<u8>) -> Self {
        Canned {
            caps: dev.capabilities().unwrap(),
            keys: dev.public_keys_now(),
            response,
            sign_calls: 0,
        }
    }
}

impl HardwareSigner for Canned {
    fn capabilities(&mut self) -> Result<DeviceCapabilities, DeviceError> {
        Ok(self.caps.clone())
    }
    fn public_keys(&mut self, _k: &KeyReference) -> Result<DevicePublicKeys, DeviceError> {
        Ok(self.keys.clone())
    }
    fn sign(&mut self, _r: &SigningRequest) -> Result<SigningResponse, DeviceError> {
        self.sign_calls += 1;
        SigningResponse::parse(&self.response).map_err(DeviceError::InvalidResponse)
    }
}

/// Wraps a device and counts sign calls.
pub struct Counting<D> {
    pub inner: D,
    pub sign_calls: usize,
}

impl<D: HardwareSigner> HardwareSigner for Counting<D> {
    fn capabilities(&mut self) -> Result<DeviceCapabilities, DeviceError> {
        self.inner.capabilities()
    }
    fn public_keys(&mut self, k: &KeyReference) -> Result<DevicePublicKeys, DeviceError> {
        self.inner.public_keys(k)
    }
    fn sign(&mut self, r: &SigningRequest) -> Result<SigningResponse, DeviceError> {
        self.sign_calls += 1;
        self.inner.sign(r)
    }
}

/// Byte offsets of the request fields (envelope version 1 layout).
pub struct Layout {
    pub chain_len: usize,
    pub chain: usize,
    pub key_ref_len: usize,
    pub flags: usize,
    pub action: usize,
    pub kind: usize,
    pub amount: usize,
    pub fee: usize,
    pub from: usize,
    pub to: usize,
    pub asset: usize,
    pub signing_len: usize,
    pub signing: usize,
}

impl Layout {
    pub fn of(wire: &[u8]) -> Layout {
        let chain_len = 6;
        let chain = 7;
        let key_ref_len = chain + wire[chain_len] as usize;
        let flags = key_ref_len + 1 + wire[key_ref_len] as usize;
        let action = flags + 1;
        let kind = action + 1;
        let amount = kind + 1;
        let fee = amount + 8;
        let from = fee + 8 + 1;
        let to = from + wire[from - 1] as usize + 1;
        let asset = to + wire[to - 1] as usize + 1;
        let signing_len = asset + wire[asset - 1] as usize;
        let signing = signing_len + 4;
        Layout {
            chain_len,
            chain,
            key_ref_len,
            flags,
            action,
            kind,
            amount,
            fee,
            from,
            to,
            asset,
            signing_len,
            signing,
        }
    }
}

/// Small deterministic generator for mutation tests (xorshift64*).
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

// יְהֹוָה יִרְאֶה
