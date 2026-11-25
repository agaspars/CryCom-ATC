# CryCom: A Threshold Wallet from BeDOZa

Two party Schnorr and ECDSA signing with the help of additive secret sharing

The dealer is generating key shares and then preprocessing values, ECDSA uses Beaver triples for multiplication and secure inversion

## Run

    python3 -m pytest -q
    python3 -m src.ECDSA_extension

## Tests

MPC arithmetic, signing, independent verification and invalid inputs

## Limitations

This is just a single process simulation with trusted dealer and passive parties and there are no authenticated shares, networking or active security, as well as no persistent nonce tracking across sessions
