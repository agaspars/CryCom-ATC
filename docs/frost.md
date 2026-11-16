# FROST

Two-party threshold Schnorr signing using the official Zcash Foundation FROST library.

The experiment uses a trusted dealer, two signing rounds, and signature aggregation. The resulting signature is verified independently using the Bitcoin BIP-340 reference implementation.

## Run

cargo run --manifest-path rust/Cargo.toml
python3 -m unittest discover -s tests -p "test_frost.py" -v

## External Code

FROST library: https://github.com/ZcashFoundation/frost

Version: 3.0.0
Commit: 0966bd1529aa062ad3b621af99e277f976b1c0f0

The library is downloaded automatically through Cargo. No FROST source files are copied into the project.

## Limitations

Single-process simulation with an honest dealer. No networking, distributed key generation, or malicious-security experiments.
