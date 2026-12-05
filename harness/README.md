# Mithril → OpenSSL interoperability check

Checks that threshold ML-DSA signatures from the Mithril reference code
(Celi et al., USENIX Security 2026) verify under an independent, unmodified
FIPS 204 implementation: OpenSSL's ML-DSA.

## What it does

`main.go` uses the authors' code (artifact `Threshold-ML-DSA-v1.0.0`,
[Zenodo 10.5281/zenodo.17963721](https://doi.org/10.5281/zenodo.17963721),
MD5 `bda906447dabc9344c9a410f363334ec`, unpacked under `../vendor/mithril`).
For each parameter set (ML-DSA-44/65/87) and each (T, N) in
(2,2) (2,3) (3,4) (3,5) (4,6) (5,6) (6,6), it:

1. generates a fresh threshold key with `crypto/rand`,
2. picks a random signer subset of size T (not just parties 0..T-1),
3. runs the 3-round protocol plus `Combine` on a random 32-byte message
   with a random 8-byte context string, restarting on rejection,
4. writes `pk.pem` (SubjectPublicKeyInfo with the NIST ML-DSA OID),
   `msg.bin`, `ctx.hex` and `sig.bin`.

`verify.sh` then checks every case with `openssl pkeyutl -verify`. It also
checks that three tampered variants are rejected: a changed message, a
changed context string, and one flipped signature bit.

## Run

```bash
go build -o harness . && ./harness -out out -reps 3
```

```bash
./verify.sh out
```

## Result (5 Dec 2026, Go 1.26.3, OpenSSL 4.1.0, Apple Silicon)

- 63 of 63 threshold signatures verified under OpenSSL.
- 189 of 189 tampered variants were rejected.
- Signature sizes match FIPS 204: 2420 / 3309 / 4627 bytes.
- Rejection sampling needed 1–4 attempts per signature in this run.

This tests format compatibility only. It says nothing about the protocol's
security, side channels or fault resistance.

## Second implementation: `threshold-ml-dsa` Rust crate

`../harness-rs` does the same for the third-party Rust crate
[threshold-ml-dsa v0.5.1](https://crates.io/crates/threshold-ml-dsa)
(MIT, by lattice-safe; `.crate` SHA-256
`42ce67c2c040e41727eb17b72e7324e11b0cf9001f23a3cbc148f9633ebe3c2b`, source
reviewed and unpacked under `../vendor/tmldsa-rs`). It writes `pk.der`
instead of `pk.pem`; `verify.sh` converts it.

Differences from the Go run:

- Threshold signing is ML-DSA-44 only, and the crate always uses an empty
  context string.
- Both key-generation modes are tested: trusted dealer (`from_seed`) and the
  crate's own 5-round DKG (`dkg::simulate`, all parties in one process).
- (T, N) also covers N = 7 and 8: (2,7) (3,7) (2,8) (8,8). The crate derived
  those parameters itself; the paper has no table for them.

```bash
cd ../harness-rs && cargo build --release && ./target/release/harness-rs out-rs 3
```

```bash
../harness/verify.sh out-rs
```

Result (5 Dec 2026, Rust 1.95, OpenSSL 4.1.0):

- 66 of 66 threshold signatures (dealer and DKG) verified under OpenSSL.
- 198 of 198 tampered variants were rejected.
- All signatures are 2420 bytes (ML-DSA-44).
- Signing took about 1–170 ms up to N = 6 and up to about 1 s at 8-of-8, in-process.

Note for the research: the crate's CHANGELOG reports that versions
0.3.1–0.4.0 had rejection sampling disabled by a sampler bug, and that its
earlier DKG and key-sharing let parties learn the full secret key. Format
checks like this one would not have caught either problem.
