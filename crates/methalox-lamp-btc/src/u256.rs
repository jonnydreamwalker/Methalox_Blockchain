// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Integer-only 256-bit arithmetic for proof-of-work targets and cumulative chainwork.
//!
//! No floating-point arithmetic is used anywhere in this module.

use crate::error::LampBtcError;

/// An unsigned 256-bit integer stored as four little-endian 64-bit limbs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct U256(pub [u64; 4]);

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => {}
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }
}

impl U256 {
    /// Zero.
    pub const ZERO: U256 = U256([0; 4]);
    /// One.
    pub const ONE: U256 = U256([1, 0, 0, 0]);
    /// The largest 256-bit value.
    pub const MAX: U256 = U256([u64::MAX; 4]);

    /// Builds a value from a \`u64\`.
    pub const fn from_u64(v: u64) -> U256 {
        U256([v, 0, 0, 0])
    }

    /// True if the value is zero.
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }

    /// Interprets 32 little-endian bytes as a 256-bit integer (Bitcoin's internal hash order,
    /// which is also the numeric order used for proof-of-work comparison).
    pub fn from_le_bytes(b: &[u8; 32]) -> U256 {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let mut w = [0u8; 8];
            w.copy_from_slice(&b[i * 8..i * 8 + 8]);
            *limb = u64::from_le_bytes(w);
        }
        U256(limbs)
    }

    /// Interprets 32 big-endian bytes (display order) as a 256-bit integer.
    pub fn from_be_bytes(b: &[u8; 32]) -> U256 {
        let mut r = *b;
        r.reverse();
        U256::from_le_bytes(&r)
    }

    /// Little-endian bytes.
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }

    /// Big-endian bytes (display order, as explorers print targets and chainwork).
    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = self.to_le_bytes();
        out.reverse();
        out
    }

    /// Bitwise NOT.
    pub fn not(&self) -> U256 {
        U256([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    /// Checked addition; \`None\` on overflow past 256 bits.
    pub fn checked_add(&self, other: &U256) -> Option<U256> {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, o) in out.iter_mut().enumerate() {
            let s = u128::from(self.0[i]) + u128::from(other.0[i]) + carry;
            *o = s as u64;
            carry = s >> 64;
        }
        if carry == 0 {
            Some(U256(out))
        } else {
            None
        }
    }

    /// Addition wrapping modulo 2^256.
    pub fn wrapping_add(&self, other: &U256) -> U256 {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, o) in out.iter_mut().enumerate() {
            let s = u128::from(self.0[i]) + u128::from(other.0[i]) + carry;
            *o = s as u64;
            carry = s >> 64;
        }
        U256(out)
    }

    /// Checked subtraction; \`None\` if \`other\` is larger.
    pub fn checked_sub(&self, other: &U256) -> Option<U256> {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for (i, o) in out.iter_mut().enumerate() {
            let d = i128::from(self.0[i]) - i128::from(other.0[i]) - borrow;
            if d < 0 {
                *o = (d + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                *o = d as u64;
                borrow = 0;
            }
        }
        if borrow == 0 {
            Some(U256(out))
        } else {
            None
        }
    }

    /// Left shift; \`None\` if any set bit would be shifted out or \`bits >= 256\`.
    pub fn checked_shl(&self, bits: u32) -> Option<U256> {
        if bits >= 256 {
            return if self.is_zero() {
                Some(U256::ZERO)
            } else {
                None
            };
        }
        let limb_shift = (bits / 64) as usize;
        let bit_shift = bits % 64;
        let mut out = [0u64; 4];
        for i in (0..4).rev() {
            if i < limb_shift {
                continue;
            }
            let src = i - limb_shift;
            let mut v = self.0[src] << bit_shift;
            if bit_shift > 0 && src > 0 {
                v |= self.0[src - 1] >> (64 - bit_shift);
            }
            out[i] = v;
        }
        let shifted = U256(out);
        // Shifting back must recover the original value if nothing was lost.
        if shifted.shr(bits) == *self {
            Some(shifted)
        } else {
            None
        }
    }

    /// Right shift. A shift of 256 or more yields zero.
    pub fn shr(&self, bits: u32) -> U256 {
        if bits >= 256 {
            return U256::ZERO;
        }
        let limb_shift = (bits / 64) as usize;
        let bit_shift = bits % 64;
        let mut out = [0u64; 4];
        for (i, o) in out.iter_mut().enumerate() {
            let src = i + limb_shift;
            if src >= 4 {
                continue;
            }
            let mut v = self.0[src] >> bit_shift;
            if bit_shift > 0 && src + 1 < 4 {
                v |= self.0[src + 1] << (64 - bit_shift);
            }
            *o = v;
        }
        U256(out)
    }

    /// Bit \`i\` (0 = least significant). Bits at or above 256 are zero.
    pub fn bit(&self, i: u32) -> bool {
        if i >= 256 {
            return false;
        }
        (self.0[(i / 64) as usize] >> (i % 64)) & 1 == 1
    }

    fn set_bit(&mut self, i: u32) {
        if i < 256 {
            self.0[(i / 64) as usize] |= 1u64 << (i % 64);
        }
    }

    /// Number of bits needed to represent the value (0 for zero).
    pub fn bits(&self) -> u32 {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return (i as u32) * 64 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    /// Shift left by one bit, returning the bit shifted out (bit 256).
    fn shl1_with_carry(&self) -> (U256, bool) {
        let carry = self.bit(255);
        let mut out = [0u64; 4];
        let mut c = 0u64;
        for (i, o) in out.iter_mut().enumerate() {
            *o = (self.0[i] << 1) | c;
            c = self.0[i] >> 63;
        }
        (U256(out), carry)
    }

    /// Divides by a non-zero divisor, returning \`(quotient, remainder)\`. \`None\` if the
    /// divisor is zero.
    pub fn div_rem(&self, divisor: &U256) -> Option<(U256, U256)> {
        if divisor.is_zero() {
            return None;
        }
        if self < divisor {
            return Some((U256::ZERO, *self));
        }
        let mut quotient = U256::ZERO;
        let mut rem = U256::ZERO;
        for i in (0..self.bits()).rev() {
            let (shifted, carry) = rem.shl1_with_carry();
            rem = shifted;
            if self.bit(i) {
                rem.0[0] |= 1;
            }
            // rem < 2 * divisor <= 2^257, so the carry means rem >= 2^256 > divisor.
            if carry || rem >= *divisor {
                // rem - divisor fits in 256 bits even when carry is set.
                rem = if carry {
                    rem.wrapping_add(&divisor.not()).wrapping_add(&U256::ONE)
                } else {
                    rem.checked_sub(divisor).unwrap_or(U256::ZERO)
                };
                quotient.set_bit(i);
            }
        }
        Some((quotient, rem))
    }
}

/// Result of decoding a compact \`nBits\` value, mirroring Bitcoin Core's \`SetCompact\` flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactTarget {
    /// Decoded target (meaningless if \`negative\` or \`overflow\` is set).
    pub target: U256,
    /// Sign bit set with a non-zero mantissa.
    pub negative: bool,
    /// Target does not fit in 256 bits.
    pub overflow: bool,
}

/// Decodes compact \`nBits\` exactly as Bitcoin Core's \`arith_uint256::SetCompact\`.
pub fn decode_compact(bits: u32) -> CompactTarget {
    let size = bits >> 24;
    let word = bits & 0x007f_ffff;
    let target = if size <= 3 {
        U256::from_u64(u64::from(word >> (8 * (3 - size))))
    } else {
        U256::from_u64(u64::from(word))
            .checked_shl(8 * (size - 3))
            .unwrap_or(U256::ZERO)
    };
    let negative = word != 0 && (bits & 0x0080_0000) != 0;
    let overflow =
        word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
    CompactTarget {
        target,
        negative,
        overflow,
    }
}

/// Decodes compact \`nBits\` and rejects negative, overflowing and zero targets.
pub fn checked_target_from_compact(bits: u32) -> Result<U256, LampBtcError> {
    let c = decode_compact(bits);
    if c.negative {
        return Err(LampBtcError::NegativeTarget);
    }
    if c.overflow {
        return Err(LampBtcError::TargetOverflow);
    }
    if c.target.is_zero() {
        return Err(LampBtcError::ZeroTarget);
    }
    Ok(c.target)
}

/// Encodes a target as compact \`nBits\` (Bitcoin Core's \`GetCompact\`), for building test
/// headers and checking round trips.
pub fn encode_compact(target: &U256) -> u32 {
    let mut size = target.bits().div_ceil(8);
    let mut compact: u32 = if size <= 3 {
        (target.0[0] << (8 * (3 - size))) as u32
    } else {
        target.shr(8 * (size - 3)).0[0] as u32
    };
    if compact & 0x0080_0000 != 0 {
        compact >>= 8;
        size += 1;
    }
    compact | (size << 24)
}

/// Proof of work of one block with the given target:
/// \`floor(2^256 / (target + 1))\`, computed as \`(~target / (target + 1)) + 1\`
/// (Bitcoin Core's \`GetBlockProof\`), in integer arithmetic only.
pub fn block_work(target: &U256) -> U256 {
    match target.checked_add(&U256::ONE) {
        // target + 1 == 2^256: floor(2^256 / 2^256) = 1.
        None => U256::ONE,
        Some(denom) => {
            let (q, _) = target
                .not()
                .div_rem(&denom)
                .unwrap_or((U256::ZERO, U256::ZERO));
            q.wrapping_add(&U256::ONE)
        }
    }
}
// יְהֹוָה יִרְאֶה
