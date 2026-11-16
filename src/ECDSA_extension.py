"""
Most of the protocol sequence comes from "Securing DNSSEC Keys via Threshold ECDSA from Generic MPC" paper.
Specifically the "4.5 Multiparty ECDSA Protocol Using the ABB+" section and fig. 4.
We use the notation from class for simplicity, but the ideas and logic are the same.

Comments marked NOTE point to the parts in the paper, particularly fig. 4
"""


import secrets, hashlib

from external.bip340.reference import G, n, point_mul, point_add 
# I will use g = G and q = n notation in comments to match the notes

# NOTE: stands in for Rand() in the paper: getting a uniform value in Z_q
def random_scalar():
    return secrets.randbelow(n - 1) + 1 # uniform in {1, ..., n-1}

def split(x):
    """Additive split: x = x_A + x_B mod n."""
    x_A = random_scalar()
    x_B = (x - x_A) % n
    return x_A, x_B

def split_triplet(x, y, z): # used to split (a, b, c) and (u, v, w) triplets
    (x_A, x_B), (y_A, y_B), (z_A, z_B) = split(x), split(y), split(z)
    return (x_A, y_A, z_A), (x_B, y_B, z_B)

# NOTE: Open([x]) in the paper: add exchanged halves
def reveal(x_A, x_B):
    """
    First value is your own, second is from other participant.
    Open a shared value: add the two halves mod n.
    Ex.: ALice sends c_A and Bob sends c_B, compute c = c_A + c_B
    """
    return (x_A + x_B) % n

# NOTE: H(M) from fig. 4: signing step 3 - plain SHA-256 mod q hash of the message
def H(message: bytes) -> int:
    """H(M): SHA-256 of the message, as an integer mod n."""
    return int.from_bytes(hashlib.sha256(message).digest(), "big") % n

def ecdsa_verify(pk, message, signature):
    """Plain ECDSA: no threshold code involved."""
    r, s = signature
    if not (1 <= r < n and 1 <= s < n):
        return False
    w = pow(s, -1, n)
    u1 = (H(message) * w) % n # u1 = h * s^-1
    u2 = (r * w) % n # u2 = r_x * s^-1
    P = point_add(point_mul(G, u1), point_mul(pk, u2)) # g^(u1) * pk^(u2)
    if P is None:
        return False
    return P[0] % n == r

class Participant:
    def __init__(self, key_share, inversion_triplet, mult_triplet, is_first=False):
        if not 1 <= key_share < n:
            raise ValueError("Invalid key share")
        self.key_share = key_share # sk_i
        self.inversion_triplet = inversion_triplet # (a_i, b_i, c_i)
        self.mult_triplet = mult_triplet # (u_i, v_i, w_i)
        self.c = None # Other parties' shared c
        self.k_inv_share = None # half of k^-1
        self.k_share = None # half of k
        self.R = None # nonce point g^k = g^(k_A) g^(k_B) = g^(k_A + k_B)
        self.r_x = None # x-coordinate of R, reduced mod n
        self.d = None # d = k^-1 - u (public once revealed) d = d_A +d_B = k^(-1) - u
        self.e = None # e = sk - v (public once revealed) e = e_A +e_B = sk - v
        self.is_first = is_first # the one party that adds public constants (-de) (Alice)
        self.t_share = None # half of t = sk * k^-1
        self.signature = None # (r_x, s)

    # NOTE: Convert([sk]) from Fig. 4 key generation - each party's half g^(sk_i)
    def partial_public_key(self):
        return point_mul(G, self.key_share) # g^(sk_i)

    # NOTE: Fig. 4 "User independent preprocessing", step 2: c <- Open([c])
    def c_share(self):
        """The c share to the be sent to the other party"""
        return self.inversion_triplet[2]

    def receive_c(self, other_c_share):
        """Combine the other party's half with mine to get c."""
        self.c = reveal(self.c_share(), other_c_share)

    # NOTE: Fig. 4 "User independent preprocessing" step 3: [k^-1] = [a].
    def declare_inverse(self):
        """
        k^-1_i := a_i, so half of k^-1 is half of a.
        Full shares then: k^-1 = a_A + a_B
        """
        self.k_inv_share = self.inversion_triplet[0] # k^(-1)_i = a_i

    # NOTE: Fig. 4 "User independent preprocessing" preprocessing step 4: <k> <- Convert([b]) * c^-1.
    def derive_nonce_share(self):
        """
        k_i = b_i * c^-1 mod n (c is public, so only a public number is inverted).
        k = a^-1 = b * c^-1 (since c = ab, and c is public).
        two half nonces combined: k_A + k_b = (b_A + b_B) c^(-1) = b c^(-1) = k
        """
        if self.c is None:
            raise ValueError("c not revealed")
        b_i = self.inversion_triplet[1]
        self.k_share = (b_i * pow(self.c, -1, n)) % n

    # NOTE: finishes Convert([b]) * c^-1 from step 4: <k> is held as (g^(k_A), g^(k_B))
    # Opening it is Fig. 4 "Signing" step 1: R <- Open(<k>) = k*G
    def nonce_point_share(self):
        """Broadcast g^(k_i) to the other party: g^(k_i)"""
        return point_mul(G, self.k_share)

    # NOTE: Fig. 4 "Signing" steps 1-2: R <- Open(<k>), then (r_x, r_y) <- R
    def receive_nonce_point(self, other_point):
        """R = g^(k_A) * g^(k_B): add the two points on the curve."""
        self.R = point_add(self.nonce_point_share(), other_point)
        self.r_x = self.R[0] % n
        if self.r_x == 0:
            raise ValueError("r_x = 0, discard this nonce and use a fresh triple")

    # NOTE: first half of "User dependent preprocessing" step 2, Mul([k^-1], [sk]).
    # The paper says Mul uses RandMul plus Beaver's re-randomization (ABB, Fig. 2),
    # so this opens d and e from the second triplet (u, v, w).
    def de_share(self):
        """
        Sending the halves of d and e to the other party.
        In class notes d = Open([x] XOR [u]), e = Open([y] XOR [v])
        here it's d_i = a_i - u_i, e_i = sk_i - v_i
        XOR works with bits, '-' works in Zq
        """
        if self.k_inv_share is None:
            raise ValueError("k^-1 not declared yet")
        u_i, v_i, _ = self.mult_triplet
        d_i = (self.k_inv_share - u_i) % n # d_i = a_i - u_i
        e_i = (self.key_share - v_i) % n # e_i = sk_i - v_i
        return d_i, e_i

    # NOTE: the two Open() calls inside Mul: d = Open([k^-1] - [u]), e = Open([sk] - [v])
    def receive_de(self, other_de):
        """d = d_A + d_B and e = e_A + e_B."""
        d_i, e_i = self.de_share()
        self.d = reveal(d_i, other_de[0])
        self.e = reveal(e_i, other_de[1])

    # NOTE: second half of "User dependent preprocessing" step 2:
    # [sk'] = [sk/k] = Mul([k^-1], [sk]). Our t (called it this way for simplicity) is the paper's sk'_j = sk_j / k.
    # After this each party holds the final tuple from step 3: (R, k^-1 half, t half)
    def compute_t_share(self):
        """
        t_i = e*a_i + d*sk_i + w_i, and one party (in this case Alice) subtracts d*e.
        
        t_A + t_B = e*k^(-1) + d*sk + w - d*e (given k^(-1) = d + u, sk = e + v, w = uv) =
        = e(d +u) + d(e + v) +uv -de = ed +eu + de + dv + uv -de (this is why only one party adds -de)=
        = (d + u)(e + v)= k^(-1) * sk
        """
        if self.d is None:
            raise ValueError("d and e not revealed yet")
        _, _, w_i = self.mult_triplet
        t_i = self.e * self.k_inv_share + self.d * self.key_share + w_i
        # You only need to take away de for one party
        if self.is_first:
            t_i -= self.d * self.e
        self.t_share = t_i % n

    # NOTE: Fig. 4 "Signing" step 3: [s] = H(M) * [k^-1] + r_x * [sk']
    def s_share(self, message):
        """s_i = h * a_i + r_x * t_i (public numbers multiplied by own shares)"""
        if self.t_share is None or self.r_x is None:
            raise ValueError("preprocessing not finished")
        h = H(message)
        return (h * self.k_inv_share + self.r_x * self.t_share) % n
    # NOTE: Fig. 4 "Signing" step 4: s <- Open([s]), output sigma = (r_x, s)
    def receive_s(self, other_s_share, message):
        """s = s_A + s_B, then the signature is (r_x, s)."""
        s = reveal(self.s_share(message), other_s_share)
        if s == 0:
            raise ValueError("s = 0, discard and use a fresh set")
        self.signature = (self.r_x, s)

# NOTE: plays the role of the paper's RandMul() and Rand(), done once offline.
# The paper uses a generic MPC engine here. We use a trusted dealer instead.
# If time allows we might extend this for MPC
class Dealer:
    @staticmethod
    def setup():
        # key: sk = sk_A + sk_B, retry only if sk = 0
        # NOTE: Fig. 4 "Key Generation": [sk] <- Rand().
        while True:
            sk_A, sk_B = random_scalar(), random_scalar()
            if (sk_A + sk_B) % n != 0:
                break

        # inversion triplet: c = a*b
        # NOTE: Fig. 4 "User independent preprocessing", step 1: ([a],[b],[c]) <- RandMul()
        a, b = random_scalar(), random_scalar()
        c = (a * b) % n

        # multiplication triplet: w = u*v
        # NOTE: not written directly in Fig. 4 but this is the RandMul() hidden inside Mul([k^-1],[sk])
        u, v = random_scalar(), random_scalar()
        w = (u * v) % n

        inv_A, inv_B = split_triplet(a, b, c)
        mul_A, mul_B = split_triplet(u, v, w)

        return Participant(sk_A, inv_A, mul_A, is_first=True), Participant(sk_B, inv_B, mul_B)

if __name__ == '__main__':
    alice, bob = Dealer.setup()

    def add(x, y):
        return (x + y) % n

    # the invariants, checked by reconstructing from both halves
    a, b, c = (add(x, y) for x, y in zip(alice.inversion_triplet, bob.inversion_triplet))
    u, v, w = (add(x, y) for x, y in zip(alice.mult_triplet, bob.mult_triplet))

    # pk = g^(sk_A) * g^(sk_B) = g^(sk_A + sk_B) = g^sk
    sk = add(alice.key_share, bob.key_share)
    # NOTE: Fig. 4 "Key Generation": pk = Open(Convert([sk]))
    pk = point_add(alice.partial_public_key(), bob.partial_public_key())

    # reveal c: each party sends its half, each then computes c itself
    c_A, c_B = alice.c_share(), bob.c_share()
    alice.receive_c(c_B) # c = c_A + c_B
    bob.receive_c(c_A) # c = c_B + c_A

    # k^-1_i := a_i
    alice.declare_inverse()
    bob.declare_inverse()

    # Derive part of the nonce k_i (where k = k_A + k_B)
    alice.derive_nonce_share()
    bob.derive_nonce_share()

    # Exchange the k_i by sending g^(k_i)
    alice_nonce, bob_nonce = alice.nonce_point_share(), bob.nonce_point_share()
    # Give g^(k_i) to the other party 
    # and both compute nonce point R = g^k = g^(k_A) g^(k_B) = g^(k_A + k_B)
    alice.receive_nonce_point(bob_nonce)
    bob.receive_nonce_point(alice_nonce)
    # after this you have the x coordinate of the Nonce R (r_x, y)

    # mask with the multiplication triplet and reveal d and e
    de_A, de_B = alice.de_share(), bob.de_share()
    alice.receive_de(de_B)
    bob.receive_de(de_A)

    # Compute t_i share (shares of the product sk*k^(-1))
    alice.compute_t_share()
    bob.compute_t_share()

    # Final part: compute signature scalars s locally and exchange them
    message = b"threshold ecdsa"
    s_A, s_B = alice.s_share(message), bob.s_share(message)
    alice.receive_s(s_B, message)
    bob.receive_s(s_A, message)
    assert alice.signature == bob.signature

    r_x, s = alice.signature
    k_inv = add(alice.k_inv_share, bob.k_inv_share)
    assert s == (k_inv * (H(message) + r_x * sk)) % n # the paper's formula

    # independent check: plain ECDSA verification, using only the public key
    assert ecdsa_verify(pk, message, alice.signature)
    assert not ecdsa_verify(pk, b"another message", alice.signature)
    print("Signature:", alice.signature)