# Simple two-party Schnorr signing with a trusted dealer uses the original BIP-340 functions from:
# https://github.com/bitcoin/bips/blob/master/bip-0340/reference.py
# Passive-security protocol simulator, not a production wallet

import secrets

from external.bip340.reference import (
    G, n, point_mul, point_add, has_even_y,
    bytes_from_point, bytes_from_int,
    tagged_hash, schnorr_verify
)


def rand_scalar():
    return secrets.randbelow(n - 1) + 1


class Participant:
    def __init__(self, key_share):
        if not 1 <= key_share < n:
            raise ValueError("Invalid key share")
        self.key_share = key_share
        self.nonce = None

    def public_key(self):
        return point_mul(G, self.key_share)

    def nonce_set(self, nonce):
        if self.nonce is not None:
            raise ValueError("Previous nonce not consumed")
        if not 1 <= nonce < n:
            raise ValueError("Invalid nonce")
        self.nonce = nonce

    def nonce_public(self):
        if self.nonce is None:
            raise ValueError("No nonce available")
        return point_mul(G, self.nonce)

    def signing(self, msg, P, R):
        if self.nonce is None:
            raise ValueError("Nonce already used")

        k = self.nonce
        self.nonce = None

        if not has_even_y(P):
            x = -self.key_share % n
        else:
            x = self.key_share

        if not has_even_y(R):
            k = -k % n

        e = int.from_bytes(
            tagged_hash(
                "BIP0340/challenge",
                bytes_from_point(R) + bytes_from_point(P) + msg
            ),
            "big"
        ) % n

        return (k + e * x) % n


class Dealer:
    @staticmethod
    def setup():
        while True:
            a, b = rand_scalar(), rand_scalar()
            if (a + b) % n:
                return Participant(a), Participant(b)

    @staticmethod
    def prepare(alice, bob):
        while True:
            a, b = rand_scalar(), rand_scalar()
            if (a + b) % n:
                alice.nonce_set(a)
                bob.nonce_set(b)
                return


class AliceSignOrac:
    # Alice's signing oracle for the ROS since it needs many open concurrent sessions (start) before finishing any of them (answer)
    # Computes exactly what Participant.signing computes, just split in two
    def __init__(self, key_share):
        if not 1 <= key_share < n:
            raise ValueError("Invalid key share")
        self.key_share = key_share
        self._open_nonces = {}  # session_id -> k_A (unconsumed)

    def public_key(self):
        return point_mul(G, self.key_share)

    def start(self, session_id):
        if session_id in self._open_nonces:
            raise ValueError(f"Session {session_id} already open")
        k = rand_scalar()
        self._open_nonces[session_id] = k
        return point_mul(G, k)  # R_A,i

    def answer(self, session_id, R_B, P, msg):
        if session_id not in self._open_nonces:
            raise ValueError(f"No open session {session_id}")
        k = self._open_nonces.pop(session_id)  # one-shot: consumed now

        R = point_add(point_mul(G, k), R_B)
        if R is None:
            raise ValueError("Invalid combined nonce")

        x = self.key_share if has_even_y(P) else (-self.key_share % n)
        if not has_even_y(R):
            k = -k % n

        e = int.from_bytes(
            tagged_hash(
                "BIP0340/challenge",
                bytes_from_point(R) + bytes_from_point(P) + msg
            ),
            "big"
        ) % n

        return (k + e * x) % n


def sign_threshold(msg, alice, bob):
    if len(msg) != 32:
        raise ValueError("Message must be 32 bytes")

    P = point_add(alice.public_key(), bob.public_key())
    if P is None:
        raise ValueError("Invalid public key")

    R = point_add(alice.nonce_public(), bob.nonce_public())
    if R is None:
        raise ValueError("Invalid nonce")

    s_a = alice.signing(msg, P, R)
    s_b = bob.signing(msg, P, R)

    signature = bytes_from_point(R) + bytes_from_int((s_a + s_b) % n)
    public_key = bytes_from_point(P)

    assert schnorr_verify(msg, public_key, signature)

    return signature, public_key
