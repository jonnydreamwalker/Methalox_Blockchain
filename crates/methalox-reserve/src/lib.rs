// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. All rights reserved.
// Licensed under BUSL-1.1. See LICENSE and NOTICE in the repository root.

//! Phase 2b standalone crate: fees, witness-fee reserve, paid co-witnessing accounting,
//! integer-only fee parity, and notice-rule gated configuration updates.
//!
//! Standalone only: this crate is NOT wired into `methalox-ledger`, `methalox-consensus`, or
//! `methalox-node`, and it does not modify `methalox-types` or the frozen `Transaction` layout.
//!
//! Design notes:
//! - Every `[OPEN]` economic parameter (fee-split basis points, fee floor, reserve cap,
//!   overflow target, paid co-witnessing cap, parity window/floor/ceiling/movement limit, and
//!   notice delay) is parameterized in validated typed config structs rather than hardcoded.
//! - Paid co-witnessing defaults to **OFF** (`PaidCowitnessConfig::default().enabled == false`)
//!   and sends zero atomic units unless explicitly enabled.
//! - All arithmetic uses overflow-safe integer math (`u128` / checked operations) with zero
//!   floating-point types.
//! - Locked pools governed by a veSCEPTER vote are intentionally omitted pending legal review.

pub mod codec;
pub mod config;
pub mod error;
pub mod fee_split;
pub mod notice;
pub mod parity;

pub use codec::domain_hash;
pub use config::{
    FeeFloorConfig, FeeParityConfig, FeeSplit, NoticeConfig, OverflowTarget, PaidCowitnessConfig,
    ReserveConfig, ReservePolicy, BPS_DENOMINATOR, BPS_DENOMINATOR_U32, DOMAIN_RESERVE_CONFIG,
    LEGACY_TX_FEE_BPS, RESERVE_CONFIG_VERSION, SPEC_NOTICE_BLOCKS,
};
pub use error::ReserveError;
pub use fee_split::{
    compute_legacy_transfer_fee, compute_transfer_fee, compute_transfer_fee_at_height,
    is_small_transfer, mul_bps_floor, split_fee, CowitnessPayoutReceipt, FeeAllocation,
    ReserveState, COWITNESS_RECEIPT_VERSION, DOMAIN_COWITNESS_RECEIPT,
};
pub use notice::{ChangeAuditEntry, ChangeEvent, GovernedReserveConfig, PendingConfigChange};
pub use parity::{
    compute_next_parity_rate, effective_max_step, integer_median, ParityTracker, ParityUpdate,
};
// יְהֹוָה יִרְאֶה
