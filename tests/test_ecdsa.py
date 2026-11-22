import hashlib
import pytest
from coincurve import PublicKey, ecdsa

from external.bip340.reference import n, point_add
from src.ECDSA_extension import Dealer, Participant, H, split_triplet


def sign(alice, bob, message):
    pk = point_add(alice.partial_public_key(), bob.partial_public_key())

    alice.receive_c(bob.c_share())
    bob.receive_c(alice.c_share())

    for p in (alice, bob):
        p.declare_inverse()
        p.derive_nonce_share()

    alice.receive_nonce_point(bob.nonce_point_share())
    bob.receive_nonce_point(alice.nonce_point_share())

    alice.receive_de(bob.de_share())
    bob.receive_de(alice.de_share())

    alice.compute_t_share()
    bob.compute_t_share()

    s_a, s_b = alice.s_share(message), bob.s_share(message)
    alice.receive_s(s_b, message)
    bob.receive_s(s_a, message)

    assert alice.signature == bob.signature
    return pk, alice.signature


def verify(pk, message, signature):
    r, s = signature
    s = min(s, n - s)
    compact = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    der = ecdsa.cdata_to_der(ecdsa.deserialize_compact(compact))
    return PublicKey.from_point(*pk).verify(
        der, hashlib.sha256(message).digest(), hasher=None
    )


def test_signing():
    pk, sig = sign(*Dealer.setup(), b"test")
    assert verify(pk, b"test", sig)
    assert not verify(pk, b"wrong", sig)


def test_fixed_values():
    a, b = split_triplet(3, 5, 15)
    c, d = split_triplet(11, 13, 143)

    pk, (r, s) = sign(
        Participant(2, a, c, True),
        Participant(5, b, d),
        b"fixed test"
    )

    assert s == 3 * (H(b"fixed test") + 7 * r) % n
    assert verify(pk, b"fixed test", (r, s))


def test_invalid_key():
    alice, _ = Dealer.setup()
    with pytest.raises(ValueError):
        Participant(0, alice.inversion_triplet, alice.mult_triplet)
