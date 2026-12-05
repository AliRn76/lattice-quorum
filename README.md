# Lattice Quorum

Lattice Quorum is a research toolkit for interoperability and leakage testing of threshold ML-DSA. In threshold signing, a subset of participants jointly produces a signature. The interoperability harnesses check whether OpenSSL can verify those signatures using its standard ML-DSA implementation.

| Component | Purpose |
| --- | --- |
| [Go interoperability harness](harness/) | Generates threshold signatures with Mithril for ML-DSA-44, ML-DSA-65, and ML-DSA-87. |
| [Rust interoperability harness](harness-rs/) | Generates ML-DSA-44 signatures with `threshold-ml-dsa` using trusted-dealer and distributed key generation. |
| [Leakage checker](leakcheck/) | Runs a white-box statistical check for a specific form of leakage associated with faulty rejection sampling. |

## Run the interoperability checks

Building the harnesses requires Go or Rust and the pinned upstream sources under `vendor/` at the paths specified in [go.mod](harness/go.mod) and [Cargo.toml](harness-rs/Cargo.toml). Those source directories need to be supplied locally. The verification script requires Python 3 and an OpenSSL build with ML-DSA support. The [harness notes](harness/README.md) record the upstream artifacts and toolchain versions used for the experiments.

Run either command block from the repository root.

```sh
cd harness &&
go build -o harness . &&
./harness -out out -reps 3 &&
./verify.sh out
```

```sh
cd harness-rs &&
cargo run --release -- out-rs 3 &&
../harness/verify.sh out-rs
```

For each case, the verifier expects the original signature to pass and separate changes to the message, context, and signature to fail. The [harness results](harness/README.md) report 129 accepted original signatures and 387 rejected modifications across the two implementations.
