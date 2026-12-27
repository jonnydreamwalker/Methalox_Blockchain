// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. All rights reserved.
// Licensed under BUSL-1.1. See LICENSE and NOTICE in the repository root.

use crate::codec::{domain_hash, Decoder, Encoder};
use crate::error::ReserveError;

/// Basis-point denominator (10,000 bps = 100%).
pub const BPS_DENOMINATOR: u128 = 10_000;

/// Basis-point denominator as u32 for exact sum validation.
pub const BPS_DENOMINATOR_U32: u32 = 10_000;

/// Current canonical schema version for `ReserveConfig`.
pub const RESERVE_CONFIG_VERSION: u16 = 1;

/// Spec-stated notice rule (10,000 blocks) from docs/ARCHITECTURE_AND_SECURITY_SPEC.md.
/// Kept as a reference constant; `NoticeConfig.notice_blocks` remains parameterized.
pub const SPEC_NOTICE_BLOCKS: u64 = 10_000;

/// Domain tag for canonical `ReserveConfig` fingerprints.
pub const DOMAIN_RESERVE_CONFIG: &[u8] = b"METHALOX:RESERVE:CONFIG:V1";

/// Legacy v13.5.1 proportional transaction fee rate (0.1% = 10 bps, no floor).
pub const LEGACY_TX_FEE_BPS: u16 = 10;

/// Destination bucket for reserve-cap overflow, integer division remainders, or redirected
/// paid co-witnessing slices while the paid co-witnessing switch is OFF.
///
/// Intentionally excludes the reserve itself so overflow routing always terminates cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum OverflowTarget {
    Burn = 0,
    Validators = 1,
    Founder = 2,
    Treasury = 3,
    StampingFund = 4,
}

impl OverflowTarget {
    pub fn to_tag(self) -> u8 {
        self as u8
    }

    pub fn from_tag(tag: u8) -> Result<Self, ReserveError> {
        match tag {
            0 => Ok(Self::Burn),
            1 => Ok(Self::Validators),
            2 => Ok(Self::Founder),
            3 => Ok(Self::Treasury),
            4 => Ok(Self::StampingFund),
            other => Err(ReserveError::InvalidTag {
                kind: "OverflowTarget",
                tag: other,
            }),
        }
    }
}

/// Fee-split table parameterized in basis points. All five fields must sum to 10,000 bps.
///
/// Note: `paid_cowitness_bps` is still validated as part of the table even while
/// `PaidCowitnessConfig.enabled` is `false`; when disabled, zero atomic units go to paid
/// co-witnessing and that slice routes cleanly to `PaidCowitnessConfig.disabled_redirect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeSplit {
    pub validator_bps: u16,
    pub founder_bps: u16,
    pub burn_bps: u16,
    pub reserve_bps: u16,
    pub paid_cowitness_bps: u16,
}

impl FeeSplit {
    pub fn validate(&self) -> Result<(), ReserveError> {
        let checks = [
            ("validator_bps", self.validator_bps),
            ("founder_bps", self.founder_bps),
            ("burn_bps", self.burn_bps),
            ("reserve_bps", self.reserve_bps),
            ("paid_cowitness_bps", self.paid_cowitness_bps),
        ];
        for (field, value) in checks {
            if u32::from(value) > BPS_DENOMINATOR_U32 {
                return Err(ReserveError::InvalidBps { field, value });
            }
        }
        let sum = u32::from(self.validator_bps)
            + u32::from(self.founder_bps)
            + u32::from(self.burn_bps)
            + u32::from(self.reserve_bps)
            + u32::from(self.paid_cowitness_bps);
        if sum != BPS_DENOMINATOR_U32 {
            return Err(ReserveError::SplitSumMismatch {
                sum,
                expected: BPS_DENOMINATOR_U32,
            });
        }
        Ok(())
    }

    pub(crate) fn encode_into(&self, enc: &mut Encoder) {
        enc.write_u16(self.validator_bps);
        enc.write_u16(self.founder_bps);
        enc.write_u16(self.burn_bps);
        enc.write_u16(self.reserve_bps);
        enc.write_u16(self.paid_cowitness_bps);
    }

    pub(crate) fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, ReserveError> {
        let split = Self {
            validator_bps: dec.read_u16()?,
            founder_bps: dec.read_u16()?,
            burn_bps: dec.read_u16()?,
            reserve_bps: dec.read_u16()?,
            paid_cowitness_bps: dec.read_u16()?,
        };
        split.validate()?;
        Ok(split)
    }
}

/// Fee floor rule parameters for transfers after upgrade activation.
///
/// All values are parameterized because the exact fee model and floor remain `[OPEN]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeFloorConfig {
    /// Proportional fee rate in basis points (0..=10,000).
    pub tx_fee_bps: u16,
    /// Minimum fee in atomic XSX units applied to non-exempt small transfers.
    pub min_fee: u128,
    /// Optional explicit upper bound of the "small transfer" band.
    /// When `Some(t)`, any non-exempt positive transfer with `amount <= t` pays at least
    /// `min_fee`. In all cases, `max(proportional_fee, min_fee)` applies to positive transfers.
    pub small_transfer_threshold: Option<u128>,
}

impl FeeFloorConfig {
    pub fn validate(&self) -> Result<(), ReserveError> {
        if u32::from(self.tx_fee_bps) > BPS_DENOMINATOR_U32 {
            return Err(ReserveError::InvalidBps {
                field: "fee_floor.tx_fee_bps",
                value: self.tx_fee_bps,
            });
        }
        Ok(())
    }

    pub(crate) fn encode_into(&self, enc: &mut Encoder) {
        enc.write_u16(self.tx_fee_bps);
        enc.write_u128(self.min_fee);
        enc.write_opt_u128(self.small_transfer_threshold);
    }

    pub(crate) fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, ReserveError> {
        let cfg = Self {
            tx_fee_bps: dec.read_u16()?,
            min_fee: dec.read_u128()?,
            small_transfer_threshold: dec.read_opt_u128()?,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// Witness-fee reserve cap and routing rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservePolicy {
    /// Maximum atomic units held by the witness-fee reserve.
    pub reserve_cap: u128,
    /// Destination for any portion of the reserve slice that would push balance past the cap.
    pub overflow_target: OverflowTarget,
    /// Destination for exact integer-division remainders (zero rounding loss or creation).
    pub remainder_target: OverflowTarget,
}

impl ReservePolicy {
    pub fn validate(&self) -> Result<(), ReserveError> {
        Ok(())
    }

    pub(crate) fn encode_into(&self, enc: &mut Encoder) {
        enc.write_u128(self.reserve_cap);
        enc.write_u8(self.overflow_target.to_tag());
        enc.write_u8(self.remainder_target.to_tag());
    }

    pub(crate) fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, ReserveError> {
        let policy = Self {
            reserve_cap: dec.read_u128()?,
            overflow_target: OverflowTarget::from_tag(dec.read_u8()?)?,
            remainder_target: OverflowTarget::from_tag(dec.read_u8()?)?,
        };
        policy.validate()?;
        Ok(policy)
    }
}

/// Paid co-witnessing switch and payout bounds.
///
/// `Default` explicitly sets `enabled: false` so paid co-witnessing sends nothing until
/// explicitly enabled through governance / notice-gated configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaidCowitnessConfig {
    /// Runtime switch. OFF (`false`) by default.
    pub enabled: bool,
    /// Maximum atomic units disbursed per Demiurge when enabled.
    pub max_payout_per_demiurge: u128,
    /// Where the configured `paid_cowitness_bps` slice routes while `enabled == false`.
    pub disabled_redirect: OverflowTarget,
}

impl Default for PaidCowitnessConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_payout_per_demiurge: 0,
            disabled_redirect: OverflowTarget::Validators,
        }
    }
}

impl PaidCowitnessConfig {
    pub fn validate(&self) -> Result<(), ReserveError> {
        Ok(())
    }

    pub(crate) fn encode_into(&self, enc: &mut Encoder) {
        enc.write_bool(self.enabled);
        enc.write_u128(self.max_payout_per_demiurge);
        enc.write_u8(self.disabled_redirect.to_tag());
    }

    pub(crate) fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, ReserveError> {
        let cfg = Self {
            enabled: dec.read_bool()?,
            max_payout_per_demiurge: dec.read_u128()?,
            disabled_redirect: OverflowTarget::from_tag(dec.read_u8()?)?,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// Integer-only fee-parity formula configuration.
///
/// Parameters: rolling window length for the median, floor, ceiling, and per-epoch movement
/// limits (absolute atomic delta, with an optional basis-point delta cap relative to the
/// previous epoch rate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeParityConfig {
    /// Number of most recent epoch observations included in the median (>= 1).
    pub window_len: usize,
    /// Minimum allowed parity rate in atomic units.
    pub floor: u128,
    /// Maximum allowed parity rate in atomic units (`>= floor`).
    pub ceiling: u128,
    /// Maximum absolute change allowed up or down per epoch.
    pub max_step_per_epoch: u128,
    /// Optional additional relative cap per epoch in basis points (0..=10,000) of `previous_rate`.
    pub max_step_bps_per_epoch: Option<u16>,
}

impl FeeParityConfig {
    pub fn validate(&self) -> Result<(), ReserveError> {
        if self.window_len == 0 {
            return Err(ReserveError::InvalidWindow {
                window: self.window_len,
            });
        }
        if self.window_len > u32::MAX as usize {
            return Err(ReserveError::InvalidConfig {
                reason: "parity.window_len exceeds u32::MAX",
            });
        }
        if self.floor > self.ceiling {
            return Err(ReserveError::InvalidParityBounds {
                floor: self.floor,
                ceiling: self.ceiling,
            });
        }
        if let Some(bps) = self.max_step_bps_per_epoch {
            if u32::from(bps) > BPS_DENOMINATOR_U32 {
                return Err(ReserveError::InvalidBps {
                    field: "parity.max_step_bps_per_epoch",
                    value: bps,
                });
            }
        }
        Ok(())
    }

    pub(crate) fn encode_into(&self, enc: &mut Encoder) {
        enc.write_u32(self.window_len as u32);
        enc.write_u128(self.floor);
        enc.write_u128(self.ceiling);
        enc.write_u128(self.max_step_per_epoch);
        enc.write_opt_u16(self.max_step_bps_per_epoch);
    }

    pub(crate) fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, ReserveError> {
        let cfg = Self {
            window_len: dec.read_u32()? as usize,
            floor: dec.read_u128()?,
            ceiling: dec.read_u128()?,
            max_step_per_epoch: dec.read_u128()?,
            max_step_bps_per_epoch: dec.read_opt_u16()?,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// Notice-rule configuration governing how many blocks a proposed config change must wait
/// before activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoticeConfig {
    /// Required delay in blocks between proposal and activation (>= 1).
    pub notice_blocks: u64,
}

impl NoticeConfig {
    /// Returns a `NoticeConfig` set to the spec's 10,000-block notice delay.
    pub fn spec_default() -> Self {
        Self {
            notice_blocks: SPEC_NOTICE_BLOCKS,
        }
    }

    pub fn validate(&self) -> Result<(), ReserveError> {
        if self.notice_blocks == 0 {
            return Err(ReserveError::InvalidNoticeBlocks {
                notice_blocks: self.notice_blocks,
            });
        }
        Ok(())
    }

    pub(crate) fn encode_into(&self, enc: &mut Encoder) {
        enc.write_u64(self.notice_blocks);
    }

    pub(crate) fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, ReserveError> {
        let cfg = Self {
            notice_blocks: dec.read_u64()?,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// Complete, validated configuration for Phase 2b fee rules, reserve accounting, paid
/// co-witnessing, fee parity, and notice-gated parameter updates.
///
/// Locked pools governed by a veSCEPTER vote are intentionally omitted pending legal review.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReserveConfig {
    pub version: u16,
    /// Block height at which the new fee rule activates; heights strictly below this replay
    /// under `legacy_tx_fee_bps` with no floor.
    pub activation_height: u64,
    /// Legacy proportional fee rate in bps (v13.5.1 uses 10 bps = 0.1%).
    pub legacy_tx_fee_bps: u16,
    pub fee_floor: FeeFloorConfig,
    pub fee_split: FeeSplit,
    pub reserve_policy: ReservePolicy,
    pub paid_cowitness: PaidCowitnessConfig,
    pub parity: FeeParityConfig,
    pub notice: NoticeConfig,
}

impl ReserveConfig {
    /// Validates every field and cross-field invariant.
    pub fn validate(&self) -> Result<(), ReserveError> {
        if self.version != RESERVE_CONFIG_VERSION {
            return Err(ReserveError::VersionMismatch {
                got: self.version,
                expected: RESERVE_CONFIG_VERSION,
            });
        }
        if u32::from(self.legacy_tx_fee_bps) > BPS_DENOMINATOR_U32 {
            return Err(ReserveError::InvalidBps {
                field: "legacy_tx_fee_bps",
                value: self.legacy_tx_fee_bps,
            });
        }
        self.fee_floor.validate()?;
        self.fee_split.validate()?;
        self.reserve_policy.validate()?;
        self.paid_cowitness.validate()?;
        self.parity.validate()?;
        self.notice.validate()?;
        Ok(())
    }

    /// Encodes the configuration into canonical big-endian bytes.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, ReserveError> {
        self.validate()?;
        let mut enc = Encoder::new();
        enc.write_u16(self.version);
        enc.write_u64(self.activation_height);
        enc.write_u16(self.legacy_tx_fee_bps);
        self.fee_floor.encode_into(&mut enc);
        self.fee_split.encode_into(&mut enc);
        self.reserve_policy.encode_into(&mut enc);
        self.paid_cowitness.encode_into(&mut enc);
        self.parity.encode_into(&mut enc);
        self.notice.encode_into(&mut enc);
        Ok(enc.into_bytes())
    }

    /// Decodes a configuration from canonical big-endian bytes, rejecting trailing bytes and
    /// invalid fields.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, ReserveError> {
        let mut dec = Decoder::new(bytes);
        let version = dec.read_u16()?;
        if version != RESERVE_CONFIG_VERSION {
            return Err(ReserveError::VersionMismatch {
                got: version,
                expected: RESERVE_CONFIG_VERSION,
            });
        }
        let activation_height = dec.read_u64()?;
        let legacy_tx_fee_bps = dec.read_u16()?;
        let fee_floor = FeeFloorConfig::decode_from(&mut dec)?;
        let fee_split = FeeSplit::decode_from(&mut dec)?;
        let reserve_policy = ReservePolicy::decode_from(&mut dec)?;
        let paid_cowitness = PaidCowitnessConfig::decode_from(&mut dec)?;
        let parity = FeeParityConfig::decode_from(&mut dec)?;
        let notice = NoticeConfig::decode_from(&mut dec)?;
        dec.finish()?;
        let cfg = Self {
            version,
            activation_height,
            legacy_tx_fee_bps,
            fee_floor,
            fee_split,
            reserve_policy,
            paid_cowitness,
            parity,
            notice,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Computes a deterministic domain-separated SHA-256 fingerprint of this config.
    pub fn fingerprint(&self) -> Result<[u8; 32], ReserveError> {
        let bytes = self.encode_canonical()?;
        Ok(domain_hash(DOMAIN_RESERVE_CONFIG, &bytes))
    }
}
// יְהֹוָה יִרְאֶה
