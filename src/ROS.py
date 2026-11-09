"""
ROS forgery against threshold_schnorr.py's two-round protocol.

Relies on:
  - AliceOracle.begin(session_id) which opens a session, returns R_A,i
  - AliceOracle.respond(session_id, R_B, P, message) -> returns z_A,i
    (consumes the session's nonce; same math as Participant.sign)
  - Dealer.setup() gives honest key split (alice_share, bob_share)
  - Bob is NOT wrapped in Participant: since the attack is his deviation from honest nonce sampling.
"""
import hashlib
from external.bip340.reference import (
    G, n, point_mul, point_add, has_even_y,
    bytes_from_point, bytes_from_int, tagged_hash
)
from src.threshold_schnorr import Dealer, AliceOracle, random_scalar

def setup():
    alice_p, bob_p = Dealer.setup() # Returns participant objects, from which you get key_share for each (__init__ part in Participant)
    """
    a , b = random_scalar(), random_scalar()
        if (a + b) % n: # ensures non-zero mod, since s = 0 would give g^0
            return Participant(a), Participant(b)

    random_scalar() is secrets.randbelow(n-1) + 1 which draws frm {1, ..., n-1}
    
    To summarise: Trusted dealer gives out s_A + s_B = s
    """
    alice = AliceOracle(alice_p.key_share) #Use AliceOracle to be able to open multiple nonces at once
    bob_key_share = bob_p.key_share


    P = point_add(alice.public_key(), bob_p.public_key())
    """
    alice.public_key() -> pk_A = g^(s_A)
    bob_p.public_key() -> pk_B = g^(s_B)
    point_add combines them on the curve -> g^(s_A) ⊕ g^(s_B) = g^(s_A+s_B) = g^s = P
    """
    return alice, bob_key_share, P

# Alice creates multiple nonces (r_A, i) for each open session and send over R_A, i = g^(r_A, i)
def open_sessions(alice):
    L = n.bit_length()
    sessions = {}
    for i in range(L):
        sessions[i] = alice.begin(i) # a fresh nonce sample
    return sessions # Returns a dict of public points for each session {session_id: R_A_i}

# start of the rushing adversary part
def bob_candidates(sessions, P, m_star): # m_star = m* (aka. forged msg)
    cands = {}
    for i, R_A_i in sessions.items():
        r0, r1 = random_scalar(), random_scalar() # random nonces
        R_B0, R_B1 = point_mul(G, r0), point_mul(G, r1) # computing public points for each nonce
        R0 = point_add(R_A_i, R_B0)
        R1 = point_add(R_A_i, R_B1)
        c0 = int.from_bytes(tagged_hash("BIP0340/challenge",
             bytes_from_point(R0)+bytes_from_point(P)+m_star), "big") % n
        c1 = int.from_bytes(tagged_hash("BIP0340/challenge",
             bytes_from_point(R1)+bytes_from_point(P)+m_star), "big") % n
        """
        bytes_from_point(R0) -> 32 byte x-only encoding
        same for the combined public key P
        concatenate: R || P || m*
        then hash
        int.from_bytes(..., "big") -> turn the 32-byte digest into one big integer
        % n -> reduce into the scalar field, so it's usable as a challenge c in z = k + c·s
        """
        cands[i] = {"r0": r0, "r1": r1, "R_B0": R_B0, "R_B1": R_B1, "c0": c0, "c1": c1}
    return cands

def compute_weights(cands):
    weights = {}
    for i, c in cands.items():
        diff = (c["c1"] - c["c0"]) % n
        diff_inv = pow(diff, n - 2, n)      # modular inverse (n is prime)
        weights[i] = (pow(2, i, n) * diff_inv) % n
    return weights

def compute_T0(cands, weights):
    T0 = 0
    for i, c in cands.items():
        T0 = (T0 + weights[i] * c["c0"]) % n
    return T0

if __name__ == '__main__':
    alice, bob_key_share, P = setup()
    print("Combined public key P:", P)

    sessions = open_sessions(alice)
    print(f"Opened {len(sessions)} sessions")

    m_star = hashlib.sha256(b"forged message, never signed").digest()
    assert len(m_star) == 32

    cands = bob_candidates(sessions, P, m_star)
    print(f"Built candidates for {len(cands)} sessions")
    print("Session 0 candidates: c0 =", cands[0]["c0"], " c1 =", cands[0]["c1"])

    weights = compute_weights(cands)
    print("Session 0 weight rho_0 =", weights[0])

    T0 = compute_T0(cands, weights)
    print("T0 =", T0)