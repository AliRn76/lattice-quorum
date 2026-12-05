//! The few pieces of FIPS 204 (ML-DSA-44) the leakage test needs: decoding
//! s1 from a private key, decoding (c̃, z) from a signature, SampleInBall, and
//! multiplication in Z[X]/(X^256 + 1).
//!
//! Written from the standard, independently of the implementations under test.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

pub const N: usize = 256;
pub const L: usize = 4;
pub const ETA: i64 = 2;
pub const TAU: usize = 39;
pub const GAMMA1: i64 = 1 << 17;
/// Length of the commitment hash c̃ (λ/4 bytes, λ = 128).
pub const CTILDE_BYTES: usize = 32;
pub const SK_BYTES: usize = 2560;
pub const SIG_BYTES: usize = 2420;

/// A polynomial with small integer coefficients (no reduction mod q).
pub type Poly = [i64; N];

/// Reads `count` values of `bits` bits each, least significant bit first
/// (FIPS 204 BitUnpack / BytesToBits order).
fn unpack_bits(bytes: &[u8], bits: usize, count: usize) -> Vec<i64> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut v = 0i64;
        for b in 0..bits {
            let pos = i * bits + b;
            let bit = (bytes[pos / 8] >> (pos % 8)) & 1;
            v |= i64::from(bit) << b;
        }
        out.push(v);
    }
    out
}

fn to_polys(coeffs: &[i64]) -> Vec<Poly> {
    coeffs
        .chunks(N)
        .map(|c| {
            let mut p = [0i64; N];
            p.copy_from_slice(c);
            p
        })
        .collect()
}

/// s1 from a private key: skEncode puts ρ (32) ‖ K (32) ‖ tr (64) ‖ s1 ‖ …,
/// with each s1 coefficient stored as η − s in 3 bits.
pub fn decode_s1(sk: &[u8]) -> Vec<Poly> {
    assert_eq!(sk.len(), SK_BYTES, "not an ML-DSA-44 private key");
    let raw = unpack_bits(&sk[128..128 + L * N * 3 / 8], 3, L * N);
    let s1: Vec<i64> = raw.into_iter().map(|t| ETA - t).collect();
    assert!(s1.iter().all(|s| s.abs() <= ETA), "s1 out of range: bad decoding");
    to_polys(&s1)
}

/// (c̃, z) from a signature: sigEncode puts c̃ ‖ z ‖ h, with each z
/// coefficient stored as γ1 − z in 18 bits.
pub fn decode_sig(sig: &[u8]) -> ([u8; CTILDE_BYTES], Vec<Poly>) {
    assert_eq!(sig.len(), SIG_BYTES, "not an ML-DSA-44 signature");
    let mut ctilde = [0u8; CTILDE_BYTES];
    ctilde.copy_from_slice(&sig[..CTILDE_BYTES]);
    let raw = unpack_bits(&sig[CTILDE_BYTES..CTILDE_BYTES + L * N * 18 / 8], 18, L * N);
    let z: Vec<i64> = raw.into_iter().map(|t| GAMMA1 - t).collect();
    (ctilde, to_polys(&z))
}

/// FIPS 204 Algorithm 29, SampleInBall: the challenge c with τ entries ±1.
pub fn sample_in_ball(ctilde: &[u8]) -> Poly {
    let mut h = Shake256::default();
    h.update(ctilde);
    let mut xof = h.finalize_xof();
    let mut s = [0u8; 8];
    xof.read(&mut s);
    let sign_bit = |k: usize| (s[k / 8] >> (k % 8)) & 1;

    let mut c = [0i64; N];
    for i in (N - TAU)..N {
        let mut j = [0u8; 1];
        loop {
            xof.read(&mut j);
            if usize::from(j[0]) <= i {
                break;
            }
        }
        let j = usize::from(j[0]);
        c[i] = c[j];
        c[j] = if sign_bit(i + TAU - N) == 1 { -1 } else { 1 };
    }
    c
}

/// Product in Z[X]/(X^256 + 1) (negacyclic convolution), exact over integers.
pub fn mul(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i64; N];
    for (i, &ai) in a.iter().enumerate() {
        if ai == 0 {
            continue;
        }
        for (j, &bj) in b.iter().enumerate() {
            let k = i + j;
            if k < N {
                out[k] += ai * bj;
            } else {
                out[k - N] -= ai * bj;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_has_tau_nonzero_unit_entries() {
        let c = sample_in_ball(&[7u8; CTILDE_BYTES]);
        assert_eq!(c.iter().filter(|&&x| x != 0).count(), TAU);
        assert!(c.iter().all(|&x| (-1..=1).contains(&x)));
    }

    #[test]
    fn negacyclic_wraparound() {
        let mut x = [0i64; N];
        x[N - 1] = 1; // X^255
        let mut y = [0i64; N];
        y[1] = 1; // X
        let p = mul(&x, &y); // X^256 = -1
        assert_eq!(p[0], -1);
        assert_eq!(p.iter().map(|v| v.abs()).sum::<i64>(), 1);
    }
}
