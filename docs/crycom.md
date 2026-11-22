# CryCom: A Threshold Wallet from BeDOZa

This is the two party Schnorr and ECDSA signing using additive secret sharing and trusted-dealer preprocessing.

ECDSA uses Beaver triples for multiplication and secure inversion. The `bedoza.py` module provides basic arithmetic MPC operations and the Beaver multiplication used by ECDSA.

## Run

python3 -m pytest -q -p no:cacheprovider
python3 -m src.ECDSA_extension

## Tests

Tests cover MPC arithmetic, Schnorr and ECDSA correctness, independent signature verification, fixed values, and invalid inputs.

## Limitations

This is a single-process simulation with a trusted dealer and passive parties. There is no networking, active security, or protection against nonce reuse across sessions. This is not a production wallet.
