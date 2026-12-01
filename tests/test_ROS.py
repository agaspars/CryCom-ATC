import hashlib
import pytest

from external.bip340.reference import n, bytes_from_point, bytes_from_int, schnorr_verify
from src.ROS import (
    setup, open_sessions, bob_candidates, compute_weights, compute_T0,
    build_R_star, compute_c_star, compute_bits, check_ros_equation,
    finish_sessions, forge_signature,
)


def run_attack():
    alice, bob_key_share, P = setup()
    sessions = open_sessions(alice)
    messages = [hashlib.sha256(f"session message {i}".encode()).digest() for i in range(len(sessions))]
    m_star = hashlib.sha256(b"forged message, never signed").digest()

    cands = bob_candidates(sessions, P, messages)
    weights = compute_weights(cands)
    T0 = compute_T0(cands, weights)
    R_star = build_R_star(sessions, weights)
    c_star = compute_c_star(R_star, P, m_star)
    bits = compute_bits(c_star, T0, len(sessions))
    assert check_ros_equation(cands, weights, bits, c_star, n)

    z_squiggle = finish_sessions(alice, cands, bits, P, messages, bob_key_share)
    R_star, z_star = forge_signature(z_squiggle, weights, n, R_star)

    signature = bytes_from_point(R_star) + bytes_from_int(z_star)
    pk = bytes_from_point(P)
    return pk, m_star, signature, schnorr_verify(m_star, pk, signature)


# Forged signature eventually verifies, for a message Alice never signed
def test_forgery_verifies():
    for _ in range(3):
        _, _, _, ok = run_attack()
        if ok:
            return
    pytest.fail("no verifying forgery within 3 attempts")


# A tampered forgery must not verify
def test_corrupted_forgery_fails():
    for _ in range(3):
        pk, m_star, signature, ok = run_attack()
        if ok:
            z_star = int.from_bytes(signature[32:], "big")
            bad_signature = signature[:32] + bytes_from_int((z_star + 1) % n)
            assert not schnorr_verify(m_star, pk, bad_signature)
            return
    pytest.fail("no verifying forgery within 3 attempts")


# compute_bits must reconstruct (c_star - T0) mod n exactly
def test_compute_bits_roundtrip():
    L = n.bit_length()
    bits = compute_bits(12345, 100, L)
    assert sum((1 << i) * b for i, b in enumerate(bits)) % n == (12345 - 100) % n


# check_ros_equation must fail if a bit is flipped
def test_check_ros_equation_detects_tampering():
    L = n.bit_length()
    cands = {i: {"c0": i, "c1": i + 1000} for i in range(L)}
    weights = compute_weights(cands)
    T0 = compute_T0(cands, weights)
    c_star = 42
    bits = compute_bits(c_star, T0, L)

    assert check_ros_equation(cands, weights, bits, c_star, n)
    bits[0] ^= 1
    assert not check_ros_equation(cands, weights, bits, c_star, n)