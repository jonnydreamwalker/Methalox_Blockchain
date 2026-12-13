// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Hardware cold-wallet signing for Methalox (software only).
//!
//! What is here: a versioned, canonical signing-request and signed-response envelope
//! (`envelope`), the human-readable summary a device must show and the strict derivation that
//! ties it to the signing bytes (`summary`), device-independent frame splitting and reassembly
//! (`framing`), the `HardwareSigner` trait (`device`), the wallet flow that uses any such
//! device (`wallet`), and, behind the `emulator` feature, a software device for tests.
//!
//! What is not here: any real device, any chip, any transport (QR, USB, NFC drivers), and any
//! connection to the node or consensus. The transaction format, its field order and the signing
//! bytes are untouched. The specification a chip partner builds against is
//! docs/HARDWARE_WALLET_SPEC.md.

mod codec;
pub mod consts;
pub mod device;
pub mod envelope;
pub mod error;
pub mod framing;
pub mod summary;
pub mod wallet;

/// A software reference device. Tests and integrators only: keys live in memory and are never
/// written anywhere.
#[cfg(feature = "emulator")]
pub mod emulator;

pub use consts::*;
pub use device::{
    short_address, Algorithm, Attestation, AttestationVerifier, DeviceCapabilities,
    DevicePublicKeys, FirmwareVersion, HardwareSigner,
};
pub use envelope::{
    hash_request_bytes, KeyReference, RefusalReason, RequiredSignatures, SignedResponse,
    SigningRequest, SigningResponse,
};
pub use error::{ColdSignError, DeviceError, EnvelopeError, FramingError};
pub use framing::{crc32, split_message, Frame, FrameProfile, Progress, Reassembler};
pub use summary::{parse_signing_bytes, DisplayKind, DisplaySummary};
pub use wallet::{build_request, cold_sign, ColdSignOptions, ColdSigned, MajorActionSignature};

// יְהֹוָה יִרְאֶה
