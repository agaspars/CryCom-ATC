import os
import pytest

from coincurve import PublicKeyXOnly
from external.bip340.reference import schnorr_verify, n
from src.threshold_schnorr import Dealer, Participant, sign_threshold


# Check joint Schnorr signing
def test_signing():
    for _ in range(5):
        alice, bob = Dealer.setup()
        Dealer.prepare(alice, bob)

        msg = os.urandom(32)
        signature, public_key = sign_threshold(msg, alice, bob)

        assert schnorr_verify(msg, public_key, signature)
        assert PublicKeyXOnly(public_key).verify(signature, msg)


# Reject an incorrect message
def test_incorrect_message():
    alice, bob = Dealer.setup()
    Dealer.prepare(alice, bob)

    msg = os.urandom(32)
    signature, public_key = sign_threshold(msg, alice, bob)

    assert not schnorr_verify(os.urandom(32), public_key, signature)


# Check consumed nonce reuse
def test_nonce_reuse():
    alice, bob = Dealer.setup()
    Dealer.prepare(alice, bob)

    sign_threshold(os.urandom(32), alice, bob)

    with pytest.raises(ValueError):
        sign_threshold(os.urandom(32), alice, bob)


# Reject an invalid nonce
def test_invalid_nonce():
    alice, bob = Dealer.setup()

    with pytest.raises(ValueError):
        alice.nonce_set(0)


# Reject invalid combined key
def test_invalid_key():
    alice = Participant(1)
    bob = Participant(n - 1)

    alice.nonce_set(1)
    bob.nonce_set(2)

    with pytest.raises(ValueError):
        sign_threshold(os.urandom(32), alice, bob)


# Reject invalid key shares
def test_invalid_key_share():
    with pytest.raises(ValueError):
        Participant(0)

    with pytest.raises(ValueError):
        Participant(n)
