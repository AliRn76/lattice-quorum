//! Statistical test for secret leakage through ML-DSA signatures.
//!
//! Rejection sampling exists so that the response z = y + c·s1 is
//! distributed independently of the secret s1. If rejection is broken or
//! disabled, z keeps a component along c·s1, so z and c·s1 correlate.
//!
//! The test signs many messages under a key whose s1 it knows (a standard
//! ML-DSA-44 key, split with the crate's a posteriori sharing). It then
//! computes, for each signature, d = ⟨z, c·s1⟩ over all 1024 coefficients,
//! and reports the one-sided t-statistic of mean(d). The same statistic
//! against an unrelated random s1' is a built-in null control.
//!
//! Usage:
//!   leakcheck <fips|v040|v041|v051> [count] [t] [n]   sign live, then test
//!   leakcheck dump <dir>                               test a dump written by
//!                                                      ../harness/leakdump (Mithril)

mod fips204;

use std::path::Path;
use std::time::{Duration, Instant};

use dilithium::params::ML_DSA_44;
use rand::rngs::OsRng;
use rand::seq::index::sample;
use rand::{Rng, RngCore};

use fips204::{decode_s1, decode_sig, mul, sample_in_ball, Poly, ETA, L, N, SIG_BYTES};

/// t-statistic above which the run is reported as leaking. Under no leakage
/// the statistic is approximately standard normal.
const LEAK_THRESHOLD: f64 = 5.0;
const MAX_RETRIES: usize = 100;
/// Number of unrelated random s1' used as null controls.
const DECOYS: usize = 4;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map_or("fips", String::as_str).to_owned();
    if mode == "dump" {
        let dir = args.get(2).expect("usage: leakcheck dump <dir>");
        run_dump(Path::new(dir));
        return;
    }
    let count: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let t: u8 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(2);
    let n: u8 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(2);
    let mut rng = OsRng;

    // A standard ML-DSA-44 key: we keep the secret, so we know s1.
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let (pk, sk) = dilithium::sign::keypair(ML_DSA_44, &seed);
    let mut test = Test::new(decode_s1(&sk), &mut rng);

    let mut signer = Signer::new(&mode, &sk, t, n, &mut rng);
    let started = Instant::now();
    for _ in 0..count {
        let mut msg = [0u8; 32];
        rng.fill_bytes(&mut msg);
        let sig = signer.sign(&msg, t, n, &mut rng);
        test.check(&pk, &msg, &sig);
    }

    let label = if mode == "fips" { mode.clone() } else { format!("{mode} t={t} n={n}") };
    test.report(&label, started.elapsed());
}

/// Tests signatures dumped by `leakdump`: s1.bin (1024 signed bytes), pk.bin,
/// msgs.bin (32 bytes each) and sigs.bin (2420 bytes each), empty context.
fn run_dump(dir: &Path) {
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    let s1_raw = read("s1.bin");
    assert_eq!(s1_raw.len(), L * N, "s1.bin must hold {} coefficients", L * N);
    let s1: Vec<Poly> = s1_raw
        .chunks(N)
        .map(|c| {
            let mut p = [0i64; N];
            for (x, &b) in p.iter_mut().zip(c) {
                *x = i64::from(b as i8);
            }
            p
        })
        .collect();
    let (pk, msgs, sigs) = (read("pk.bin"), read("msgs.bin"), read("sigs.bin"));
    assert_eq!(msgs.len() / 32, sigs.len() / SIG_BYTES, "message and signature counts differ");

    let mut test = Test::new(s1, &mut OsRng);
    let started = Instant::now();
    for (msg, sig) in msgs.chunks(32).zip(sigs.chunks(SIG_BYTES)) {
        test.check(&pk, msg, sig);
    }
    test.report(&format!("dump {}", dir.display()), started.elapsed());
}

/// Accumulates the statistic for the true s1 and for several decoys.
struct Test {
    s1: Vec<Poly>,
    decoys: Vec<Vec<Poly>>,
    real: Stats,
    null: Vec<Stats>,
    invalid: usize,
}

impl Test {
    fn new(s1: Vec<Poly>, rng: &mut OsRng) -> Self {
        Test {
            s1,
            decoys: (0..DECOYS).map(|_| random_s1(rng)).collect(),
            real: Stats::default(),
            null: (0..DECOYS).map(|_| Stats::default()).collect(),
            invalid: 0,
        }
    }

    /// Verifies one signature with a standard ML-DSA-44 verifier, then adds it
    /// to the statistics.
    fn check(&mut self, pk: &[u8], msg: &[u8], sig: &[u8]) {
        if !dilithium::sign::verify(ML_DSA_44, sig, msg, &[], pk) {
            self.invalid += 1;
            return;
        }
        let (ctilde, z) = decode_sig(sig);
        let c = sample_in_ball(&ctilde);
        self.real.push(&z, &c, &self.s1);
        for (stats, decoy) in self.null.iter_mut().zip(&self.decoys) {
            stats.push(&z, &c, decoy);
        }
    }

    fn report(&self, label: &str, elapsed: Duration) {
        let nulls: Vec<f64> = self.null.iter().map(Stats::t_stat).collect();
        let null_text: Vec<String> = nulls.iter().map(|t| format!("{t:+.2}")).collect();
        println!("implementation : {label}");
        println!("signatures     : {} valid, {} invalid, {:.1?}", self.real.n, self.invalid, elapsed);
        println!("t vs true s1   : {:+.2}  (corr {:+.5})", self.real.t_stat(), self.real.corr());
        println!("t vs random s1 : {}  (null controls)", null_text.join(" "));
        let verdict = if self.invalid > 0 {
            "INVALID SIGNATURES"
        } else if nulls.iter().any(|t| t.abs() > LEAK_THRESHOLD) {
            "INCONCLUSIVE (null control failed)"
        } else if self.real.t_stat() > LEAK_THRESHOLD {
            "LEAK: z correlates with c*s1"
        } else {
            "no leak detected"
        };
        println!("verdict        : {verdict}");
    }
}

/// The implementation under test, holding one shared key.
enum Signer {
    Fips(Vec<u8>),
    V040(tml04::sdk::ThresholdMlDsa44Sdk),
    V041(tml041::sdk::ThresholdMlDsa44Sdk),
    V051(tml05::sdk::ThresholdMlDsa44Sdk),
}

impl Signer {
    fn new(mode: &str, sk: &[u8], t: u8, n: u8, rng: &mut OsRng) -> Self {
        match mode {
            "fips" => Signer::Fips(sk.to_vec()),
            "v040" => {
                let mut share_seed = [0u8; 32];
                rng.fill_bytes(&mut share_seed);
                Signer::V040(
                    tml04::sdk::ThresholdMlDsa44Sdk::from_existing_key(sk, &share_seed, t, n, MAX_RETRIES)
                        .expect("v0.4.0 key sharing failed"),
                )
            }
            "v041" => {
                let mut share_seed = [0u8; 32];
                rng.fill_bytes(&mut share_seed);
                Signer::V041(
                    tml041::sdk::ThresholdMlDsa44Sdk::from_existing_key(sk, &share_seed, t, n, MAX_RETRIES)
                        .expect("v0.4.1 key sharing failed"),
                )
            }
            "v051" => Signer::V051(
                tml05::sdk::ThresholdMlDsa44Sdk::from_existing_key(sk, t, n, MAX_RETRIES, rng)
                    .expect("v0.5.1 key sharing failed"),
            ),
            other => panic!("unknown mode {other}; use fips, v040, v041 or v051"),
        }
    }

    fn sign(&mut self, msg: &[u8], t: u8, n: u8, rng: &mut OsRng) -> Vec<u8> {
        let active = random_signers(t, n, rng);
        match self {
            Signer::Fips(sk) => {
                let mut sig = vec![0u8; SIG_BYTES];
                let mut rnd = [0u8; 32];
                rng.fill_bytes(&mut rnd);
                dilithium::sign::sign_signature(ML_DSA_44, &mut sig, msg, &[], &rnd, sk);
                sig
            }
            Signer::V040(sdk) => sdk.threshold_sign(&active, msg, rng).expect("v0.4.0 signing failed").to_vec(),
            Signer::V041(sdk) => sdk.threshold_sign(&active, msg, rng).expect("v0.4.1 signing failed").to_vec(),
            Signer::V051(sdk) => sdk.threshold_sign(&active, msg, rng).expect("v0.5.1 signing failed").to_vec(),
        }
    }
}

/// Running sums for d = ⟨z, c·s⟩ across signatures, plus pooled moments for
/// the correlation coefficient.
#[derive(Default)]
struct Stats {
    n: usize,
    sum: f64,
    sum_sq: f64,
    zz: f64,
    cc: f64,
}

impl Stats {
    fn push(&mut self, z: &[Poly], c: &Poly, s: &[Poly]) {
        let mut d = 0f64;
        for l in 0..L {
            let cs = mul(c, &s[l]);
            for k in 0..N {
                let (zk, ck) = (z[l][k] as f64, cs[k] as f64);
                d += zk * ck;
                self.zz += zk * zk;
                self.cc += ck * ck;
            }
        }
        self.n += 1;
        self.sum += d;
        self.sum_sq += d * d;
    }

    fn t_stat(&self) -> f64 {
        let n = self.n as f64;
        let mean = self.sum / n;
        let var = (self.sum_sq / n - mean * mean) * n / (n - 1.0);
        mean / (var / n).sqrt()
    }

    /// Pooled Pearson correlation between z and c·s coefficients (both have
    /// mean zero by symmetry).
    fn corr(&self) -> f64 {
        self.sum / (self.zz * self.cc).sqrt()
    }
}

fn random_s1(rng: &mut OsRng) -> Vec<Poly> {
    (0..L)
        .map(|_| {
            let mut p = [0i64; N];
            for x in &mut p {
                *x = rng.gen_range(-ETA..=ETA);
            }
            p
        })
        .collect()
}

fn random_signers(t: u8, n: u8, rng: &mut OsRng) -> Vec<u8> {
    let mut a: Vec<u8> = sample(rng, n as usize, t as usize).into_iter().map(|i| i as u8).collect();
    a.sort_unstable();
    a
}
