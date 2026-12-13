// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! The human-readable summary a device must show, and the strict parser that derives it from the
//! signing bytes. The summary is never trusted on its own: a request is accepted only if the
//! summary equals what `DisplaySummary::from_signing_bytes` computes from the bytes to be signed.
//! That is what makes the screen and the signature say the same thing.

use crate::consts::{MAX_DISPLAY_TEXT_BYTES, MAX_SIGNING_BYTES};
use crate::error::EnvelopeError;
use methalox_crypto::{account_address, AccountKey, SigningScheme, TX_SIGNING_DOMAIN};
use methalox_ledger::tx_fee;
use methalox_types::{Transaction, TransactionKind, CHAIN_ID};

/// The transaction kinds this protocol version cold-signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayKind {
    Transfer,
    Stake,
}

impl DisplayKind {
    pub const fn code(self) -> u8 {
        match self {
            DisplayKind::Transfer => 1,
            DisplayKind::Stake => 2,
        }
    }

    pub fn from_code(code: u8) -> Result<Self, EnvelopeError> {
        match code {
            1 => Ok(DisplayKind::Transfer),
            2 => Ok(DisplayKind::Stake),
            other => Err(EnvelopeError::UnknownKind(other)),
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            DisplayKind::Transfer => "TRANSFER",
            DisplayKind::Stake => "STAKE",
        }
    }
}

/// What the device shows the user before it signs. Amounts and the fee are integers in the
/// chain's base units, exactly as in the transaction: the protocol applies no decimal scaling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplaySummary {
    pub kind: DisplayKind,
    pub amount: u64,
    pub fee: u64,
    pub from: String,
    pub to: String,
    pub asset: String,
}

/// Display text is printable ASCII only (0x20 to 0x7e), 1 to MAX_DISPLAY_TEXT_BYTES bytes. That
/// keeps look-alike characters and bidirectional-override tricks off the device screen: a
/// transaction whose recipient or asset needs anything else is not cold-signable.
pub fn validate_display_text(field: &'static str, text: &str) -> Result<(), EnvelopeError> {
    if text.is_empty() || text.len() > MAX_DISPLAY_TEXT_BYTES {
        return Err(EnvelopeError::InvalidDisplayText(field));
    }
    if !text.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(EnvelopeError::InvalidDisplayText(field));
    }
    Ok(())
}

impl DisplaySummary {
    /// Derive the summary from an unsigned transaction, refusing anything the user could not
    /// fully see: a signature already present, hidden commitment fields, an account that is not
    /// ML-DSA-44-only (the device signs ML-DSA-44), an address that does not match the key, or
    /// a kind outside Transfer and Stake.
    pub fn from_transaction(tx: &Transaction) -> Result<Self, EnvelopeError> {
        if !tx.signature.is_empty() {
            return Err(EnvelopeError::UnsupportedTransaction(
                "transaction is already signed",
            ));
        }
        if !tx.commitment.is_empty() || tx.blinding_factor != 0 {
            return Err(EnvelopeError::UnsupportedTransaction(
                "commitment fields are not shown on the device",
            ));
        }
        let key = AccountKey::decode(&tx.public_key)
            .map_err(|_| EnvelopeError::UnsupportedTransaction("sender public key is invalid"))?;
        if key.scheme != SigningScheme::MlDsa44 {
            return Err(EnvelopeError::UnsupportedTransaction(
                "sender account is not an ML-DSA-44-only account",
            ));
        }
        if account_address(&tx.public_key) != tx.from {
            return Err(EnvelopeError::UnsupportedTransaction(
                "from address does not match the sender public key",
            ));
        }
        let kind = match &tx.kind {
            TransactionKind::Transfer => DisplayKind::Transfer,
            TransactionKind::Stake { amount, vrf_pubkey } => {
                if *amount != tx.amount || !vrf_pubkey.is_empty() {
                    return Err(EnvelopeError::UnsupportedTransaction(
                        "stake must carry the transaction amount and no hidden key",
                    ));
                }
                DisplayKind::Stake
            }
            TransactionKind::AnchorPrivate { .. } => {
                return Err(EnvelopeError::UnsupportedTransaction(
                    "private settlement anchors are not cold-signed in envelope version 1",
                ))
            }
        };
        let fee = tx_fee(tx).ok_or(EnvelopeError::InvalidField("fee overflows"))?;
        validate_display_text("from", &tx.from)?;
        validate_display_text("to", &tx.to)?;
        validate_display_text("asset", &tx.asset)?;
        Ok(DisplaySummary {
            kind,
            amount: tx.amount,
            fee,
            from: tx.from.clone(),
            to: tx.to.clone(),
            asset: tx.asset.clone(),
        })
    }

    /// Parse signing bytes and derive the summary in one step. This is the computation a device
    /// performs on the bytes it is about to sign.
    pub fn from_signing_bytes(bytes: &[u8]) -> Result<(Self, Transaction), EnvelopeError> {
        let tx = parse_signing_bytes(bytes)?;
        let summary = Self::from_transaction(&tx)?;
        Ok((summary, tx))
    }

    /// The fields in a fixed order for a device screen, one "LABEL: value" line each.
    pub fn display_lines(&self) -> Vec<String> {
        vec![
            format!("ACTION: {}", self.kind.label()),
            format!("TO: {}", self.to),
            format!("AMOUNT: {} {}", self.amount, self.asset),
            format!("FEE: {} {}", self.fee, self.asset),
            format!("FROM: {}", self.from),
        ]
    }
}

/// Strict inverse of `methalox_crypto::tx_signing_bytes`:
/// TX_SIGNING_DOMAIN ‖ u64le(len(chain_id)) ‖ chain_id ‖ bincode(transaction with empty signature).
/// Rejects another chain ID, trailing bytes, a non-canonical encoding and a non-empty signature.
pub fn parse_signing_bytes(bytes: &[u8]) -> Result<Transaction, EnvelopeError> {
    if bytes.len() > MAX_SIGNING_BYTES {
        return Err(EnvelopeError::Oversize {
            field: "signing bytes",
            max: MAX_SIGNING_BYTES,
            got: bytes.len(),
        });
    }
    let rest = bytes
        .strip_prefix(TX_SIGNING_DOMAIN)
        .ok_or(EnvelopeError::SigningBytes("missing signing domain"))?;
    let mut chain_prefix = Vec::with_capacity(8 + CHAIN_ID.len());
    chain_prefix.extend_from_slice(&(CHAIN_ID.len() as u64).to_le_bytes());
    chain_prefix.extend_from_slice(CHAIN_ID.as_bytes());
    let body = rest
        .strip_prefix(&chain_prefix[..])
        .ok_or(EnvelopeError::WrongChainId)?;
    let tx: Transaction = bincode::deserialize(body)
        .map_err(|_| EnvelopeError::SigningBytes("transaction does not decode"))?;
    let canonical = bincode::serialize(&tx)
        .map_err(|_| EnvelopeError::SigningBytes("transaction does not re-encode"))?;
    if canonical != body {
        return Err(EnvelopeError::SigningBytes(
            "transaction encoding is not canonical",
        ));
    }
    if !tx.signature.is_empty() {
        return Err(EnvelopeError::SigningBytes(
            "signing bytes carry a signature",
        ));
    }
    Ok(tx)
}

// יְהֹוָה יִרְאֶה
