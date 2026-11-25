# CryCom and ATC

This is the 2 course projects about threshold signatures and secure computation

## For Cryptographic Computing

A threshold wallet with Schnorr and ECDSA signing

Uses additive secret sharing, trusted dealer preprocessing and also Beaver triples

## For Advanced Topics in Cybersecurity

Threshold Schnorr, ROS attacks and FROST

We are trying to mostly cover basic threshold signing and its security limitations

## Implementation

* `src/schnorr.py` Standard BIP-340 Schnorr
* `src/threshold_schnorr.py` Two party Schnorr
* `src/ECDSA_extension.py` Threshold ECDSA
* `src/bedoza.py` Basic arithmetic MPC
* `src/ROS.py` ROS experiment
* `src/frost.rs` FROST signing in Rust
* `tests/` Tests for both projects

## Run
    python3 -m pip install pytest coincurve
    python3 -m pytest -q
    python3 -m src.ECDSA_extension
    cargo run --quiet --manifest-path rust/Cargo.toml

## Sources

Bitcoin BIP-340 https://github.com/bitcoin/bips/tree/master/bip-0340
The original Bitcoin reference code and test vectors are kept unchanged in `external/bip340/`

FROST comes from https://github.com/ZcashFoundation/frost

More details in `docs/crycom.md` and `docs/frost.md`

## Limitations

Educational simulations without networking or full malicious security

P.S. This is not intended for real production use
