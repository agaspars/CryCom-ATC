"""
ROS forgery against threshold_schnorr.py's two-round protocol.

Relies on:
  - AliceSignOrac.start(session_id) which opens a session, returns R_A,i
  - AliceSignOrac.answer(session_id, R_B, P, message) -> returns z_A,i
    (consumes the session's nonce; same math as Participant.signing)
  - Dealer.setup() gives honest key split (alice_share, bob_share)
  - Bob is NOT wrapped in Participant: since the attack is his deviation from honest nonce sampling.
"""
import hashlib
from external.bip340.reference import (
    G, n, point_mul, point_add, has_even_y,
    bytes_from_point, bytes_from_int, tagged_hash, schnorr_verify
)
from src.threshold_schnorr import Dealer, AliceSignOrac, rand_scalar

def setup():
    """
    Explanation matching the notes:
    Trusted dealer draws x_A, x_B in Z_q with x_A + x_B != 0 (mod q),
    so that x = x_A + x_B is a valid, nonzero secret key. Dealer.setup() internally:
    resample both shares if they sum to 0, since x = 0 would give P = g^0, the identity point.
    """
    alice_p, bob_p = Dealer.setup() # Returns participant objects, from which you get key_share for each (__init__ part in Participant)
    alice = AliceSignOrac(alice_p.key_share) #Use AliceOracle to be able to open multiple nonces at once
    bob_key_share = bob_p.key_share # x_B, Bob's own share


    P = point_add(alice.public_key(), bob_p.public_key())
    """
    alice.public_key() -> pk_A = g^(s_A)
    bob_p.public_key() -> pk_B = g^(s_B)
    point_add combines them on the curve -> g^(s_A) g^(s_B) = g^(s_A+s_B) = g^s = P
    """
    return alice, bob_key_share, P

# Alice creates multiple nonces (r_A, i) for each open session and send over R_A, i = g^(r_A, i)
def open_sessions(alice):
    L = n.bit_length()
    sessions = {}
    for i in range(L):
        sessions[i] = alice.start(i) # a fresh nonce sample
    return sessions # Returns a dict of public points for each session {session_id: R_A_i}


def bob_candidates(sessions, P, messages):
    cands = {}
    for i, R_A_i in sessions.items():
        m_i = messages[i]
        while True:
            r0 = rand_scalar() # Nonce for 0 bit
            R_B0 = point_mul(G, r0)
            R0 = point_add(R_A_i, R_B0)
            if not has_even_y(R0):
                continue
            r1 = rand_scalar() # Nonce for 1 bit
            R_B1 = point_mul(G, r1)
            R1 = point_add(R_A_i, R_B1)
            if not has_even_y(R1):
                continue
            # A challenge for each 0 and 1: c = H(R_b || P || m_i)
            c0 = int.from_bytes(tagged_hash("BIP0340/challenge",
                bytes_from_point(R0)+bytes_from_point(P)+m_i), "big") % n
            c1 = int.from_bytes(tagged_hash("BIP0340/challenge",
                bytes_from_point(R1)+bytes_from_point(P)+m_i), "big") % n
            if c0 != c1: # Small chance of this happening
                break
        """
        bytes_from_point(R0) -> 32 byte x-only encoding
        same for the combined public key P
        concatenate: R || P || m_i
        then hash
        int.from_bytes(..., "big") -> turn the 32-byte digest into one big integer
        % n -> reduce into the scalar field, so it's usable as a challenge c in z = r + c·x
        """
        cands[i] = {"r0": r0, "r1": r1, "R_B0": R_B0, "R_B1": R_B1, "c0": c0, "c1": c1}
    return cands

# ρ_i = 2^i / (c_i^1 − c_i^0) mod n
def compute_weights(cands):
    weights = {}
    for i, c in cands.items():
        diff = (c["c1"] - c["c0"]) % n # (c_i^1 − c_i^0)
        diff_inv = pow(diff, n - 2, n) # -> 1 / diff modular inverse (n is prime)
        weights[i] = (pow(2, i, n) * diff_inv) % n # 2^i · (1/diff) = 2^i / (c_i^1 − c_i^0) = ρ_i
    return weights

# T0 = −ρ_0
# from notes its ρ_0 = − Σ_i ρ_i · c_i^0
# ρ(x1,...,xl) = −T0 + Σ_i ρ_i · x_i
def compute_T0(cands, weights):
    T0 = 0
    for i, c in cands.items():
        T0 = (T0 + weights[i] * c["c0"]) % n # = Σ_i ρ_i · c_i^0
    return T0

# R* = R_{l+1} = Π_i (R_A,i)^(ρ_i)
def build_R_star(sessions, weights):
    R_star = None

    # The loop runs for every session, 
    # and point_add accumulates (R_A,i)^(ρ_i) into a running total
    for i, R_A_i in sessions.items():
        term = point_mul(R_A_i, weights[i]) # computes (R_A,i)^(ρ_i) for one session 
        # (scaling Alice’s nonce point by that session’s weight)
        R_star = term if R_star is None else point_add(R_star, term)
    return R_star

# Compute a forged challenge c* using the forged R*: c* = H(R* || P || m*)
# The whole point of the attack is to hit this value while using the derived weights
def compute_c_star(R_star, P, m_star):
    return int.from_bytes(tagged_hash("BIP0340/challenge",
        bytes_from_point(R_star) + bytes_from_point(P) + m_star), "big") % n

def compute_bits(c_star, T0, L):
    target = (c_star - T0) % n # the number whose binary digits tell you everything
    bits = []
    for i in range(L):
        bits.append((target >> i) & 1) # (target >> i) & 1 extracts bit i (shift right by i places, keep only the lowest bit)
    return bits # tells for sesion i, whther it is a 0 or 1 branch


# Check whther the combination of chosen challenges actually hit c*?
# lhs = Σ_i ρ_i · c_i^{(b_i)}   (the "weighted sum" ρ(u_1,...,u_l) + T0, evaluated at the bits we picked)
# This must equal c* = Σ_i ρ_i · c_i^{(b_i)} by construction (compute_bits solved exactly for this),
# so this check should always pass
def check_ros_equation(cands, weights, bits, c_star, n):
    weighted_sum = 0
    for i, bit in enumerate(bits):
        c_chosen = cands[i]["c1"] if bit else cands[i]["c0"]  # c_i^{(b_i)}: the challenge for the branch we're using
        weighted_sum = (weighted_sum + weights[i] * c_chosen) % n  # += ρ_i · c_i^{(b_i)}
    return weighted_sum == c_star  # Σ_i ρ_i · c_i^{(b_i)} =? c*

# Bob actually finishes each session with Alice
def finish_sessions(alice, cands, bits, P, messages, bob_key_share):
    z_squiggle = {} # in notes z^~
    x_B = bob_key_share if has_even_y(P) else (-bob_key_share) % n  # match Alice's key-share parity convention
    for i, bit in enumerate(bits):
        c = cands[i]
        R_B_chosen = c["R_B1"] if bit else c["R_B0"] # pick whichever of the two candidates matches b_i (the bits that were read of in c*)
        c_chosen = c["c1"] if bit else c["c0"]
        z_H = alice.answer(i, R_B_chosen, P, messages[i]) # z_i^H (H - honest)
        """
        Bob actually sends his chosen R_B to Alice, 
        consuming session i's nonce for real. 
        Alice computes her honest response the normal way 
        (same math as Participant.signing)
        """
        z_squiggle[i] = (z_H + c_chosen * bob_key_share) % n   # z̃^~_i = z_i_H + c_i^{b_i}·s_C  (H- honest, C - corrupt)
        """
        Bob adds his own contribution
        (s_C = his secret share - bob_key_share)
        weighted by that session's chosen challenge, 
        folding his piece into Alice's honest piece.
        """
    return z_squiggle

# final combination z* = Σ_i ρ_i · z̃^~_i (mod n)
def forge_signature(z_squiggle, weights, n, R_star):
    z_star = 0
    for i, zt in z_squiggle.items():
        z_star = (z_star + weights[i] * zt) % n
    return R_star, z_star


if __name__ == '__main__':
    outcomes = []
    while True: # Run it multiple times isn ce BIp can fail because of an uneven y coordinate
        alice, bob_key_share, P = setup()
        #print("Combined public key P:", P)
        print("Public key done")

        sessions = open_sessions(alice)
        print(f"Opened {len(sessions)} sessions")

        # There are L messages. Each session Alice signs one of them
        messages = [hashlib.sha256(f"session message {i}".encode()).digest() for i in range(len(sessions))]
        for m in messages:
            assert len(m) == 32

        # This is Bob's message, that Alice never signs m_l+1
        m_star = hashlib.sha256(b"forged message, never signed").digest()
        assert len(m_star) == 32    
        assert m_star not in messages  # m* must not collide with any session message

        cands = bob_candidates(sessions, P, messages)
        weights = compute_weights(cands)
        T0 = compute_T0(cands, weights)

        R_star = build_R_star(sessions, weights)
        c_star = compute_c_star(R_star, P, m_star)

        bits = compute_bits(c_star, T0, len(sessions))

        # check if c* = 
        assert check_ros_equation(cands, weights, bits, c_star, n), "ROS equation does not hold"

        z_squiggle = finish_sessions(alice, cands, bits, P, messages, bob_key_share)
        R_star, z_star = forge_signature(z_squiggle, weights, n, R_star)

        signature = bytes_from_point(R_star) + bytes_from_int(z_star)
        public_key = bytes_from_point(P)

        # It might not work right away, because of BIP signature with only x
        ok = schnorr_verify(m_star, public_key, signature)
        outcomes.append(ok)
        print("R* has even y:", has_even_y(R_star))
        print("Forged signature verifies:", ok)
        if ok: # If you found a valid forged signature, stop
            print(f'Valid signature: {signature}')
            break
    print(outcomes)