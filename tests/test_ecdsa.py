import pytest
from coincurve import PublicKey, ecdsa

from external.bip340.reference import n, point_add
from src.ECDSA_extension import Dealer, Participant, H, split_triplet


def sign(alice, bob, msg):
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

    s_a, s_b = alice.s_share(msg), bob.s_share(msg)
    alice.receive_s(s_b, msg)
    bob.receive_s(s_a, msg)

    assert alice.signature == bob.signature
    return pk, alice.signature


# Verify using coincurve
def verify(pk, msg, signature):
    r, s = signature
    s = min(s, n - s)

    compact = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    der_signature = ecdsa.cdata_to_der(ecdsa.deserialize_compact(compact))

    return PublicKey.from_point(*pk).verify(der_signature, msg)


# Test normal threshold signing
def test_signing():
    pk, sig = sign(*Dealer.setup(), b"test")
    assert verify(pk, b"test", sig)
    assert not verify(pk, b"wrong", sig)


# Check with fixed values
def test_fixed_values():
    a, b = split_triplet(3, 5, 15)
    c, d = split_triplet(11, 13, 143)

    alice = Participant(2, a, c, True)
    bob = Participant(5, b, d)
    msg = b"test"

    pk, (r, s) = sign(alice, bob, msg)

    assert s == 3 * (H(msg) + 7 * r) % n
    assert verify(pk, msg, (r, s))


# Reject invalid key share
def test_invalid_key():
    alice, _ = Dealer.setup()

    with pytest.raises(ValueError):
        Participant(0, alice.inversion_triplet, alice.mult_triplet)
