from coincurve import PrivateKey, PublicKeyXOnly

Q = int(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
    "BAAEDCE6AF48A03BBFD25E8CD0364141", 16
)


def sign(message: bytes, secret_key: bytes) -> bytes:
    """Generate a standard BIP-340 Schnorr signature."""
    if len(message) != 32 or len(secret_key) != 32:
        raise ValueError("Message and secret key must be 32 bytes")

    return PrivateKey(secret_key).sign_schnorr(message)


def verify(message: bytes, public_key: bytes, signature: bytes) -> bool:
    """Verify a BIP-340 Schnorr signature."""
    if len(message) != 32 or len(public_key) != 32 or len(signature) != 64:
        return False

    try:
        return PublicKeyXOnly(public_key).verify(signature, message)
    except (ValueError, TypeError):
        return False
