# Threshold Schnorr: ROS and FROST

## ROS attack

The ROS attack shows why simple threshold Schnorr is not secure when a participant is malicious. The attacker opens many signing sessions at the same time and chooses which nonce to use only after seeing the other party's nonces. With enough sessions, the attacker can then forge a signature on a message that was never signed [Benhamouda et al.](https://eprint.iacr.org/2020/945).

Our experiment attacks the two party scheme in `src/threshold_schnorr.py`. It opens 256 concurrent sessions, picks one of two candidate nonces in each session, and combines the responses into a valid BIP-340 signature on a new message. The forged signature is checked with the Bitcoin BIP-340 reference code.

### Run
    python3 -m src.ROS

### Notes
* The attack succeeds in about half of the runs, because the final nonce point must have an even y coordinate. The script tries again when it does not.
* The attack is against our own simple scheme, which has no nonce commitments. It does not work against the FROST implementation bellow.
* The original FROST was also broken by this attack. The Zcash library uses binding factors, which tie each nonce to the message and the signer set and stop the attack.

## FROST

Frost implementation covers two party threshold Schnorr using the Zcash Foundation FROST library

The dealer generates key shares and both parties complete two signing rounds and the final signature is later checked using the Bitcoin BIP-340 reference

### Run
    cargo run --quiet --manifest-path rust/Cargo.toml
    python3 -m pytest tests/test_frost.py -q

### Source
https://github.com/ZcashFoundation/frost

Cargo downloads the library without copying its source into our project

### Limitations

Similarly, this is a single process simulation with a trusted dealer, there is no networking, distributed key generation or malicious security experiments
