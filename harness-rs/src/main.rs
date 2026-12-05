//! Produces threshold ML-DSA-44 signatures with the `threshold-ml-dsa` crate
//! (v0.5.1) and writes them in the same layout as the Go harness, so that
//! `../harness/verify.sh` can check them with OpenSSL.
//!
//! Two key-generation modes are covered:
//! - `dealer`: `ThresholdMlDsa44Sdk::from_seed` with a random seed;
//! - `dkg`: the crate's own 5-round DKG, run in-process via `dkg::simulate`.
//!
//! The crate signs with an empty FIPS 204 context string, so `ctx.hex` is empty.

use std::fs;
use std::path::Path;

use rand::rngs::OsRng;
use rand::seq::index::sample;
use rand::RngCore;
use threshold_ml_dsa::dkg;
use threshold_ml_dsa::sdk::ThresholdMlDsa44Sdk;

/// Upper bound on full-protocol restarts, as in the crate's examples.
const MAX_RETRIES: usize = 100;

/// DER prefix of a SubjectPublicKeyInfo for a 1312-byte ML-DSA-44 key
/// (OID 2.16.840.1.101.3.4.3.17, no parameters).
const SPKI_PREFIX_44: [u8; 22] = [
    0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x03, 0x11, 0x03, 0x82, 0x05, 0x21, 0x00,
];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out = args.get(1).map_or("out-rs", String::as_str);
    let reps: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(3);

    let pairs: [(u8, u8); 11] = [
        (2, 2), (2, 3), (3, 4), (3, 5), (4, 6), (5, 6), (6, 6), // paper's range
        (2, 7), (3, 7), (2, 8), (8, 8),                         // crate-derived parameters
    ];
    let mut rng = OsRng;

    for mode in ["dealer", "dkg"] {
        for &(t, n) in &pairs {
            for r in 0..reps {
                let mut sdk = match make_sdk(mode, t, n, &mut rng) {
                    Ok(s) => s,
                    Err(e) => {
                        println!("SKIP {mode} t={t} n={n}: {e}");
                        break;
                    }
                };
                let mut msg = [0u8; 32];
                rng.fill_bytes(&mut msg);
                let mut active: Vec<u8> = sample(&mut rng, n as usize, t as usize)
                    .into_iter()
                    .map(|i| i as u8)
                    .collect();
                active.sort_unstable();

                let started = std::time::Instant::now();
                match sdk.threshold_sign(&active, &msg, &mut rng) {
                    Ok(sig) => {
                        let dir = Path::new(out).join(format!("rs-{mode}_p44_t{t}_n{n}_r{r}"));
                        write(&dir, sdk.pk(), &msg, &sig);
                        println!(
                            "OK   {mode} t={t} n={n} r={r} signers={active:?} sig={}B {:?}",
                            sig.len(),
                            started.elapsed()
                        );
                    }
                    Err(e) => println!("FAIL {mode} t={t} n={n} r={r}: sign error {e:?}"),
                }
            }
        }
    }
}

/// Builds a signer for (t, n) with a fresh key from the chosen mode.
fn make_sdk(mode: &str, t: u8, n: u8, rng: &mut OsRng) -> Result<ThresholdMlDsa44Sdk, String> {
    if mode == "dealer" {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        return ThresholdMlDsa44Sdk::from_seed(&seed, t, n, MAX_RETRIES).map_err(|e| format!("{e:?}"));
    }
    let mut context = [0u8; 32];
    rng.fill_bytes(&mut context);
    let (pk, sks, _transcript) = dkg::simulate(t, n, context, rng).map_err(|e| format!("dkg: {e:?}"))?;
    ThresholdMlDsa44Sdk::from_party_keys(pk, sks, MAX_RETRIES).map_err(|e| format!("{e:?}"))
}

/// Writes pk.der (SubjectPublicKeyInfo), msg.bin, an empty ctx.hex and sig.bin.
fn write(dir: &Path, pk: &[u8], msg: &[u8], sig: &[u8]) {
    fs::create_dir_all(dir).expect("create output dir");
    let mut der = SPKI_PREFIX_44.to_vec();
    der.extend_from_slice(pk);
    fs::write(dir.join("pk.der"), der).expect("write pk");
    fs::write(dir.join("msg.bin"), msg).expect("write msg");
    fs::write(dir.join("ctx.hex"), b"").expect("write ctx");
    fs::write(dir.join("sig.bin"), sig).expect("write sig");
}
