# CryCom and ATC

Two course projects at Aarhus University about threshold signatures and secure computation, by Arnas Bielinis and Andrejs Gaspars.

## For Cryptographic Computing

A threshold wallet from BeDOZa: two party Schnorr and ECDSA signing.

Uses additive secret sharing, trusted dealer preprocessing and Beaver triples. Details in [`docs/crycom.md`](docs/crycom.md).

## For Advanced Topics in Cybersecurity

Threshold Schnorr, ROS attacks and FROST

We cover basic threshold signing and its security limitations: the ROS attack on our two party Schnorr scheme, and FROST as the protection against it. Details in [`docs/ros_and_frost.md`](docs/ros_and_frost.md).

## Implementation

* `src/schnorr.py` Standard BIP-340 Schnorr
* `src/threshold_schnorr.py` Two party Schnorr
* `src/ECDSA_extension.py` Threshold ECDSA
* `src/bedoza.py` Basic arithmetic MPC
* `src/ROS.py` ROS experiment
* `src/frost.rs` FROST signing in Rust
* `tests/` Tests for both projects

## Requirements

* Python 3 with `pytest` and `coincurve`
* Rust and cargo, for the FROST part

## Run
    python3 -m pip install pytest coincurve
    python3 -m pytest -q
    python3 -m src.ECDSA_extension
    python3 -m src.ROS
    cargo run --quiet --manifest-path rust/Cargo.toml

## Sources

Bitcoin BIP-340 https://github.com/bitcoin/bips/tree/master/bip-0340
The original Bitcoin reference code and test vectors are kept unchanged in `external/bip340/`

FROST comes from https://github.com/ZcashFoundation/frost

## Limitations

These are educational simulations. Both parties run in one process with a trusted dealer, and there is no networking or full malicious security.

* ECDSA triples are not marked as used, so reusing one would leak the key.
* The ROS experiment attacks our own simple Schnorr scheme, not a real system.

Not for production use.
