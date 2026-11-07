from coincurve import PrivateKey
from src.schnorr import sign, verify


def test_schnorr_signing():
    private_key = PrivateKey()
    message = bytes(32)

    signature = sign(message, private_key.secret)
    public_key = private_key.public_key_xonly.format()

    assert verify(message, public_key, signature)
    assert not verify(bytes([1]) * 32, public_key, signature)


def test_invalid_signature():
    private_key = PrivateKey()
    message = bytes(32)

    signature = bytearray(sign(message, private_key.secret))
    signature[10] ^= 1

    assert not verify(message, private_key.public_key_xonly.format(), bytes(signature))
