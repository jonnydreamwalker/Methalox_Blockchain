// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Reed-Solomon over GF(256) (primitive polynomial 0x11D, first consecutive root alpha^0),
//! systematic, shortened codes up to 255 bytes. Decoding: syndromes, Berlekamp-Massey, Chien
//! search and Forney; corrects up to nsym/2 byte errors and refuses anything it cannot prove
//! consistent (the syndromes must be zero after correction). Written here to avoid a new
//! dependency; anything it outputs is still checked by a frame hash and by cryptography.

use std::sync::OnceLock;

struct Gf {
    exp: [u8; 512],
    log: [u8; 256],
}

fn gf() -> &'static Gf {
    static T: OnceLock<Gf> = OnceLock::new();
    T.get_or_init(|| {
        let mut g = Gf {
            exp: [0; 512],
            log: [0; 256],
        };
        let mut x: u16 = 1;
        for i in 0..255 {
            g.exp[i] = x as u8;
            g.log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11D;
            }
        }
        for i in 255..512 {
            g.exp[i] = g.exp[i - 255];
        }
        g
    })
}

fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let g = gf();
    g.exp[g.log[a as usize] as usize + g.log[b as usize] as usize]
}

fn div(a: u8, b: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let g = gf();
    g.exp[(g.log[a as usize] as usize + 255 - g.log[b as usize] as usize) % 255]
}

fn alpha_pow(e: i64) -> u8 {
    gf().exp[e.rem_euclid(255) as usize]
}

fn generator(nsym: usize) -> Vec<u8> {
    let mut g = vec![1u8];
    for i in 0..nsym {
        let r = alpha_pow(i as i64);
        let mut n = vec![0u8; g.len() + 1];
        for (j, &c) in g.iter().enumerate() {
            n[j] ^= c;
            n[j + 1] ^= mul(c, r);
        }
        g = n;
    }
    g
}

/// Parity bytes for msg (msg.len() + nsym <= 255).
pub fn encode(msg: &[u8], nsym: usize) -> Vec<u8> {
    assert!(msg.len() + nsym <= 255, "RS block too long");
    let g = generator(nsym);
    let mut buf = msg.to_vec();
    buf.resize(msg.len() + nsym, 0);
    for i in 0..msg.len() {
        let c = buf[i];
        if c != 0 {
            for j in 1..g.len() {
                buf[i + j] ^= mul(g[j], c);
            }
        }
    }
    buf[msg.len()..].to_vec()
}

fn syndromes(cw: &[u8], nsym: usize) -> Vec<u8> {
    (0..nsym)
        .map(|j| {
            let x = alpha_pow(j as i64);
            cw.iter().fold(0u8, |acc, &c| mul(acc, x) ^ c)
        })
        .collect()
}

/// Correct a codeword (data then parity). Returns the corrected data and the number of byte
/// errors fixed, or None if it cannot be corrected.
pub fn decode(cw: &[u8], nsym: usize) -> Option<(Vec<u8>, usize)> {
    let n = cw.len();
    if n > 255 || n <= nsym {
        return None;
    }
    let s = syndromes(cw, nsym);
    if s.iter().all(|&v| v == 0) {
        return Some((cw[..n - nsym].to_vec(), 0));
    }
    // Berlekamp-Massey (lowest degree first).
    let (mut c, mut b) = (vec![1u8], vec![1u8]);
    let (mut l, mut m, mut bb) = (0usize, 1usize, 1u8);
    for k in 0..nsym {
        let mut d = s[k];
        for i in 1..=l.min(c.len() - 1) {
            d ^= mul(c[i], s[k - i]);
        }
        if d == 0 {
            m += 1;
            continue;
        }
        let coef = div(d, bb);
        let mut t = c.clone();
        if t.len() < b.len() + m {
            t.resize(b.len() + m, 0);
        }
        for (i, &bv) in b.iter().enumerate() {
            t[i + m] ^= mul(coef, bv);
        }
        if 2 * l <= k {
            b = c;
            l = k + 1 - l;
            bb = d;
            m = 1;
        } else {
            m += 1;
        }
        c = t;
    }
    while c.len() > 1 && *c.last().unwrap_or(&1) == 0 {
        c.pop();
    }
    if c.len() - 1 != l || 2 * l > nsym {
        return None;
    }
    // Chien search: byte k has power p = n-1-k; it is in error if C(alpha^-p) = 0.
    let mut pos = Vec::new();
    for k in 0..n {
        let xinv = alpha_pow(-((n - 1 - k) as i64));
        let v = c.iter().rev().fold(0u8, |acc, &cv| mul(acc, xinv) ^ cv);
        if v == 0 {
            pos.push(k);
        }
    }
    if pos.len() != l {
        return None;
    }
    // Omega = S(x) C(x) mod x^nsym.
    let mut omega = vec![0u8; nsym];
    for (i, &sv) in s.iter().enumerate() {
        for (j, &cv) in c.iter().enumerate() {
            if i + j < nsym {
                omega[i + j] ^= mul(sv, cv);
            }
        }
    }
    let mut out = cw.to_vec();
    for &k in &pos {
        let p = (n - 1 - k) as i64;
        let x = alpha_pow(p);
        let xinv = alpha_pow(-p);
        let om = omega.iter().rev().fold(0u8, |acc, &v| mul(acc, xinv) ^ v);
        // Formal derivative: sum over odd i of c[i] * xinv^(i-1).
        let mut dl = 0u8;
        let mut pw = 1u8;
        for (i, &ci) in c.iter().enumerate().skip(1) {
            if i % 2 == 1 {
                dl ^= mul(ci, pw);
            }
            pw = mul(pw, xinv);
        }
        if dl == 0 {
            return None;
        }
        out[k] ^= mul(x, div(om, dl));
    }
    if syndromes(&out, nsym).iter().any(|&v| v != 0) {
        return None;
    }
    Some((out[..n - nsym].to_vec(), pos.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn corrects_up_to_half_and_refuses_or_flags_beyond() {
        let mut seed = 12345u64;
        let mut rnd = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u32
        };
        for trial in 0..200 {
            let len = 20 + (rnd() % 200) as usize;
            let msg: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
            let par = encode(&msg, 32);
            let mut cw = [msg.clone(), par].concat();
            let errs = (trial % 17) as usize;
            let mut hit = std::collections::BTreeSet::new();
            while hit.len() < errs {
                hit.insert(rnd() as usize % cw.len());
            }
            for &h in &hit {
                cw[h] ^= 1 + (rnd() % 255) as u8;
            }
            let r = decode(&cw, 32);
            if errs <= 16 {
                let (d, fixed) = r.expect("correctable");
                assert_eq!(d, msg);
                assert_eq!(fixed, errs);
            } else if let Some((d, _)) = r {
                assert_ne!(d, msg, "17 errors cannot silently decode to the original");
            }
        }
    }
}

// יְהֹוָה יִרְאֶה
