# FROST

Frost implementation covers two party threshold Schnorr using the Zcash Foundation FROST library

The dealer generates key shares and both parties complete two signing rounds and the final signature is later checked using the Bitcoin BIP-340 reference

## Run
    cargo run --quiet --manifest-path rust/Cargo.toml
    python3 -m pytest tests/test_frost.py -q

## Source
https://github.com/ZcashFoundation/frost

Cargo downloads the library without copying its source into our project

## Limitations

Similarly, this is a single process simulation with a trusted dealer, there is no networking, distributed key generation or malicious security experiments
