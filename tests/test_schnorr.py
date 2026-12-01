from coincurve import PrivateKey
from src.schnorr import sign, verify


# Check standard Schnorr signing
def test_schnorr_signing():
    private_key = PrivateKey()
    msg = bytes(32)

    signature = sign(msg, private_key.secret)
    public_key = private_key.public_key_xonly.format()

    assert verify(msg, public_key, signature)
    assert not verify(bytes([1]) * 32, public_key, signature)


# Reject a modified signature
def test_wrong_signature():
    private_key = PrivateKey()
    msg = bytes(32)

    signature = bytearray(sign(msg, private_key.secret))
    signature[10] ^= 1

    assert not verify(msg, private_key.public_key_xonly.format(), bytes(signature))
