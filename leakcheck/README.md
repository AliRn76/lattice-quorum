# leakcheck: does a threshold ML-DSA implementation leak its secret?

A statistical test that catches broken or disabled rejection sampling, the bug
class that format checks (a standard verifier accepting the signature) cannot
see.

## Idea

In ML-DSA a signature carries z = y + c·s1. Rejection sampling discards
candidates so that the published z is distributed independently of the
secret s1. If rejection is broken, z keeps a component along c·s1, so the
two correlate.

The test:

1. creates a standard ML-DSA-44 key, so the secret s1 is known;
2. splits it with the implementation's a posteriori key sharing;
3. produces many threshold signatures with random signer subsets, and
   checks that each one verifies;
4. decodes each signature's c̃ and z, rebuilds the challenge c with
   SampleInBall, and computes d = ⟨z, c·s1⟩ over all 1024 coefficients;
5. reports the one-sided t-statistic of mean(d). With no leakage it is
   roughly standard normal. Above 5, the run is flagged as leaking.

A built-in null control repeats step 4 with an unrelated random s1'. It must
stay near zero; otherwise the run is reported as inconclusive.

The FIPS 204 decoding (`src/fips204.rs`) is written from the standard, not
taken from the implementations under test.

This is a white-box test: it needs the secret key. It suits an implementer's
test suite or CI, or an evaluation lab. It is not an attack.

## Run

```bash
cargo build --release
```

```bash
./target/release/leakcheck v040 200000 2 2
```

Modes:

- `fips`: standard single-signer ML-DSA (negative control).
- `v040`: threshold-ml-dsa 0.4.0. It has two bugs: the hyperball sampler bug,
  and a broken a posteriori key sharing (uniform shares plus a non-short
  remainder, fixed only in 0.5.0).
- `v041`: 0.4.1. Its source differs from 0.4.0 only in `src/fvec.rs`, the
  sampler fix (checked with `diff -r`). Its key sharing is still the broken
  one, so it separates the two bugs.
- `v051`: 0.5.1, both bugs fixed.

The arguments after the mode are the number of signatures, T and N.

## Results (5 Dec 2026, 2-of-2, 200,000 signatures each, Apple Silicon)

| Implementation | Sampler | Key sharing | t vs true s1 | t vs random s1 | Time | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| threshold-ml-dsa 0.4.0 | buggy | broken | **+12.21** | −0.68 | 110 s | Leak |
| threshold-ml-dsa 0.4.1 | fixed | broken | +0.84 | +2.46 | 173 s | No leak |
| threshold-ml-dsa 0.5.1 | fixed | fixed | +0.73 | +2.51 | 172 s | No leak |
| Standard ML-DSA-44 (dilithium-rs) | n/a | n/a | −0.67 | +0.54 | 35 s | No leak |

The 0.4.1 control shows that the detected leak comes from the sampler bug:
fixing only the sampler removes it, while the broken sharing stays.

All 800,000 signatures were accepted by dilithium-rs's standard ML-DSA-44
verifier, including every one from the buggy version. (OpenSSL checked the
0.5.1 output in `../harness-rs`; it has not been run on 0.4.x output.)

The leak is small per signature (pooled correlation about 0.0009), which is
why about 200,000 signatures are needed. A short 2,000-signature run of
0.4.0 gave t = +1.26, consistent with t growing with the square root of the
sample size.

Two of the four null controls came out near +2.5. Each is within chance
(one-sided p ≈ 0.006), and their true-s1 statistics stay lower, so they do
not indicate a leak. Later runs use four random s1' instead of one.

## Mithril (authors' Go code)

Mithril keeps its key shares in a Go `internal` package, so the test needs a
small hook in the vendored copy (`vendor/mithril/.../thmldsa44`). Both hook
files are marked "LEAKAGE-TEST HOOK" and are not part of the authors'
artifact:

- `leakhook.go` (in `thmldsa44` and in `thmldsa44/internal`): returns the full
  s1 as the sum of all subset shares, and adds a switch that skips the
  hyperball rejection check. The switch is off by default.
- `internal/dilithium.go`: the rejection check in `ComputeResponses` gained
  `!DisableRejectionForTesting &&`. Nothing else changed.

Mithril's own unit tests still pass with the hook in place.

`../harness/leakdump` signs with Mithril and writes `s1.bin`, `pk.bin`,
`msgs.bin` and `sigs.bin` (empty context). `leakcheck dump <dir>` reads them.

```bash
cd ../harness && go build -o leakdump-bin ./leakdump && ./leakdump-bin -out /tmp/dump -count 200000 -t 2 -n 2
```

```bash
./target/release/leakcheck dump /tmp/dump
```

Add `-norej` to `leakdump-bin` for the broken positive control.

Results (5 Dec 2026, 2-of-2, 200,000 signatures each, four null controls):

| Implementation | Rejection | t vs true s1 | t vs random s1 | Verdict |
| --- | --- | --- | --- | --- |
| Mithril, as published | on | +0.86 | −0.91, −0.32, +0.87, −1.77 | No leak |
| Mithril, check removed | off | **+7.87** | +0.72, −2.10, −0.20, +0.66 | Leak |

The rejection-off run is a bug injected here, not a bug in Mithril. It
shows that the hook, the dump format and the test work on the Go code too.
Signing 200,000 signatures took about 3 minutes; the test took 25 seconds.

In Mithril a key's s1 is a sum of short shares, one per subset of N−T+1
parties, so its coefficients exceed η = 2 (for 2-of-2 they range over
[−4, 4]). Standard ML-DSA verification never checks this, so the keys are
still valid.

## Limits

- Only the 2-of-2 configuration and ML-DSA-44 were run so far.
- It detects one leak shape: a linear component of c·s1 in z. Other
  failures (biased nonces, leaks in per-party messages, side channels) need
  other tests.
- No result means no leak *of this kind* at this sample size, not that the
  implementation is secure.
