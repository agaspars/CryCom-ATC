import os
import pytest

from coincurve import PublicKeyXOnly
from external.bip340.reference import schnorr_verify, n
from src.threshold_schnorr import Dealer, Participant, threshold_sign


def test_signing():
    for _ in range(5):
        alice, bob = Dealer.setup()
        Dealer.prepare(alice, bob)

        message = os.urandom(32)
        signature, public_key = threshold_sign(message, alice, bob)

        assert schnorr_verify(message, public_key, signature)
        assert PublicKeyXOnly(public_key).verify(signature, message)


def test_wrong_message():
    alice, bob = Dealer.setup()
    Dealer.prepare(alice, bob)

    message = os.urandom(32)
    signature, public_key = threshold_sign(message, alice, bob)

    assert not schnorr_verify(os.urandom(32), public_key, signature)


def test_nonce_reuse():
    alice, bob = Dealer.setup()
    Dealer.prepare(alice, bob)

    threshold_sign(os.urandom(32), alice, bob)

    with pytest.raises(ValueError):
        threshold_sign(os.urandom(32), alice, bob)


def test_invalid_nonce():
    alice, bob = Dealer.setup()

    with pytest.raises(ValueError):
        alice.set_nonce(0)


def test_invalid_key():
    alice = Participant(1)
    bob = Participant(n - 1)

    alice.set_nonce(1)
    bob.set_nonce(2)

    with pytest.raises(ValueError):
        threshold_sign(os.urandom(32), alice, bob)


def test_invalid_key_share():
    with pytest.raises(ValueError):
        Participant(0)

    with pytest.raises(ValueError):
        Participant(n)
