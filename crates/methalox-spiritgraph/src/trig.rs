// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Bit-exact sine and cosine: integer CORDIC, defined here so any second implementation can match
//! it bit for bit. Phase is a u32 where 2^32 is one full turn. Results are Q16 (65536 = 1.0).
//!
//! Rounding rules: every right shift is an arithmetic shift, i.e. floor division by a power of
//! two (also for negative values); the final Q30 to Q16 step adds 2^13 then floors.

/// atan(2^-i) in turn units (2^32 per turn), rounded to nearest, i = 0..30.
const ATAN: [i64; 31] = [
    536870912, 316933406, 167458907, 85004756, 42667331, 21354465, 10679838, 5340245, 2670163,
    1335087, 667544, 333772, 166886, 83443, 41722, 20861, 10430, 5215, 2608, 1304, 652, 326, 163,
    81, 41, 20, 10, 5, 3, 1, 1,
];
/// CORDIC gain 1/prod(sqrt(1+2^-2i)) in Q30.
const GAIN_Q30: i64 = 652032874;

/// (cos, sin) of phase, Q16.
pub fn cos_sin_q16(phase: u32) -> (i32, i32) {
    let p = phase as i64;
    // Bring the angle into [-quarter, +quarter]; the other half turn is a rotation by pi.
    let (mut z, flip) = if p < (1i64 << 30) {
        (p, false)
    } else if p >= 3 * (1i64 << 30) {
        (p - (1i64 << 32), false)
    } else {
        (p - (1i64 << 31), true)
    };
    let (mut x, mut y) = (GAIN_Q30, 0i64);
    for (i, a) in ATAN.iter().enumerate() {
        let (dx, dy) = (y >> i, x >> i);
        if z >= 0 {
            x -= dx;
            y += dy;
            z -= a;
        } else {
            x += dx;
            y -= dy;
            z += a;
        }
    }
    let r = |v: i64| ((v + (1 << 13)) >> 14) as i32;
    if flip {
        (-r(x), -r(y))
    } else {
        (r(x), r(y))
    }
}

pub fn sin_q16(phase: u32) -> i32 {
    cos_sin_q16(phase).1
}

pub fn cos_q16(phase: u32) -> i32 {
    cos_sin_q16(phase).0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_points() {
        assert_eq!(cos_sin_q16(0), (65536, 0));
        assert_eq!(cos_sin_q16(1 << 30), (0, 65536));
        assert_eq!(cos_sin_q16(1 << 31), (-65536, 0));
        assert_eq!(cos_sin_q16(3 << 30), (0, -65536));
        let (c, s) = cos_sin_q16(1 << 29); // 45 degrees: 46341
        assert!((c - 46341).abs() <= 1 && (s - 46341).abs() <= 1);
    }
    #[test]
    fn unit_circle_holds() {
        for k in 0..4096u32 {
            let (c, s) = cos_sin_q16(k.wrapping_mul(1_048_573));
            let r2 = (c as i64) * (c as i64) + (s as i64) * (s as i64);
            assert!((r2 - (1i64 << 32)).abs() < (1i64 << 32) / 10_000, "k {k}");
        }
    }
}

// יְהֹוָה יִרְאֶה
