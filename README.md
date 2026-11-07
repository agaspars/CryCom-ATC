# Two-Party Schnorr

Simple two-party Schnorr signing prototype using BIP-340 and secp256k1.

## Sources

Original Bitcoin reference implementation:
https://github.com/bitcoin/bips/tree/master/bip-0340

Bitcoin Core libsecp256k1:
https://github.com/bitcoin-core/secp256k1

The files in `external/bip340/` are copied directly from Bitcoin's
GitHub repository and are not modified.

Our code in `src/` uses these functions for elliptic-curve operations,
hashing and signature verification.

## Files

- external/bip340/reference.py: Original Bitcoin Schnorr implementation.
- external/bip340/test-vectors.csv: Official BIP-340 test vectors.
- external/bip340/SOURCE.md: GitHub source links.
- src/schnorr.py: Standard Schnorr using coincurve.
- src/threshold_schnorr.py: Two-party signing with Alice, Bob and dealer.
- tests/: Correctness tests.

## Protocol

1. Dealer generates additive key shares.
2. Dealer generates fresh nonce shares.
3. Alice and Bob compute their public key and nonce points.
4. Each party computes its partial signature.
5. Partial signatures are added.
6. The result is verified using BIP-340.

## Security

This is a single-process simulator with a trusted dealer and
passive (semi-honest) participants.

It does not implement BeDOZa, malicious security, network communication
or persistent nonce storage. Do not use it with real funds.

## Tests

    python3 -m pytest -q -p no:cacheprovider
    python3 external/bip340/reference.py
