// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! The device-neutral interface. A hardware wallet of any kind (air-gapped signer, USB token,
//! NFC ring) implements `HardwareSigner`; the wallet flow in `crate::wallet` only ever talks to
//! this trait. How bytes reach the device (frames over QR, USB, NFC) is the implementor's business:
//! `crate::framing` gives the building blocks.

use crate::envelope::{KeyReference, SigningRequest, SigningResponse};
use crate::error::DeviceError;
use methalox_crypto::slhdsa::SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES;
use methalox_crypto::{account_address, mldsa44, SigningScheme};

/// Signature algorithms a device may support.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// ML-DSA-44 (FIPS 204): the primary signature. Required of every device.
    MlDsa44,
    /// SLH-DSA-SHA2-192s (FIPS 205): the second signature on major actions.
    SlhDsaSha2_192s,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FirmwareVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

/// What a device says it can do. The wallet checks this before it sends a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCapabilities {
    pub firmware_version: FirmwareVersion,
    /// The envelope version the device speaks (this crate: ENVELOPE_VERSION).
    pub envelope_version: u8,
    pub algorithms: Vec<Algorithm>,
    /// Largest request, in bytes, the device accepts.
    pub max_message_bytes: u32,
}

impl DeviceCapabilities {
    pub fn supports(&self, algorithm: Algorithm) -> bool {
        self.algorithms.contains(&algorithm)
    }

    pub fn supports_slh_dsa(&self) -> bool {
        self.supports(Algorithm::SlhDsaSha2_192s)
    }
}

/// The public keys a device holds for one key reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePublicKeys {
    pub mldsa44: mldsa44::PublicKey,
    /// The SLH-DSA-SHA2-192s public key, if the device has one.
    pub slh_dsa: Option<[u8; SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES]>,
}

impl DevicePublicKeys {
    /// The tagged account public key (mode 0x01, ML-DSA-44 only) these keys give.
    pub fn account_public_key(&self) -> Vec<u8> {
        let mut out = vec![SigningScheme::MlDsa44.tag()];
        out.extend_from_slice(self.mldsa44.as_bytes());
        out
    }

    /// The account address: hex(SHA-256(ADDRESS_DOMAIN ‖ tagged public key)).
    pub fn address(&self) -> String {
        account_address(&self.account_public_key())
    }

    /// The short form for a small screen: 8 characters, "..", 6 characters.
    pub fn short_address(&self) -> String {
        short_address(&self.address())
    }
}

/// First 8 and last 6 characters of an address, joined by "..", the same short form the node's
/// logs use. Addresses of 20 characters or fewer are returned whole.
pub fn short_address(address: &str) -> String {
    let n = address.chars().count();
    if n <= 20 {
        return address.to_string();
    }
    format!(
        "{}..{}",
        address.chars().take(8).collect::<String>(),
        address
            .chars()
            .skip(n.saturating_sub(6))
            .collect::<String>()
    )
}

/// A statement from a device about itself. The format is the chip partner's: this crate carries
/// it and hands it to an `AttestationVerifier` without interpreting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    /// Identifies the format and issuer scheme. 0xFFFF is reserved for the test emulator.
    pub format: u16,
    pub statement: Vec<u8>,
}

/// Wallet-side check of an attestation. Implemented by whoever knows the device maker's scheme.
pub trait AttestationVerifier {
    /// `challenge` is what the wallet sent; `keys` are the keys the device reported. Return
    /// Err(reason) to reject the device.
    fn verify(
        &self,
        challenge: &[u8; 32],
        keys: &DevicePublicKeys,
        attestation: &Attestation,
    ) -> Result<(), String>;
}

/// A hardware signing device. All methods take `&mut self`: a real device is a stateful link.
pub trait HardwareSigner {
    fn capabilities(&mut self) -> Result<DeviceCapabilities, DeviceError>;

    /// The public keys for `key_ref`. Never returns secret material.
    fn public_keys(&mut self, key_ref: &KeyReference) -> Result<DevicePublicKeys, DeviceError>;

    /// The short address of the account `key_ref` names.
    fn short_address(&mut self, key_ref: &KeyReference) -> Result<String, DeviceError> {
        Ok(self.public_keys(key_ref)?.short_address())
    }

    /// Show the request on the device, wait for the user, and sign. A user decline is returned
    /// as `SigningResponse::Refused`, not as an error.
    fn sign(&mut self, request: &SigningRequest) -> Result<SigningResponse, DeviceError>;

    /// Optional attestation over a wallet-chosen challenge. Devices without attestation keep the
    /// default, which answers None.
    fn attest(
        &mut self,
        _challenge: &[u8; 32],
        _key_ref: &KeyReference,
    ) -> Result<Option<Attestation>, DeviceError> {
        Ok(None)
    }
}

// יְהֹוָה יִרְאֶה
