import unittest

from external.bip340.reference import schnorr_verify
from src.frost import run_frost


def signing():
    output = run_frost()

    values = {}

    for line in output.splitlines():
        if ": " in line:
            key, value = line.split(": ", 1)
            values[key] = value

    return values


class TestFrost(unittest.TestCase):

    # Check final FROST signature
    def test_signing(self):
        result = signing()

        self.assertEqual(result["Signature verified"], "true")

        message = result["Message"].encode()
        public_key = bytes.fromhex(result["Public key"])[1:]
        signature = bytes.fromhex(result["Signature"])

        self.assertTrue(schnorr_verify(message, public_key, signature))

    # Reject an incorrect message
    def test_wrong_message(self):
        result = signing()

        public_key = bytes.fromhex(result["Public key"])[1:]
        signature = bytes.fromhex(result["Signature"])

        self.assertFalse(
            schnorr_verify(b"Wrong message", public_key, signature)
        )

    # Check fresh signing outputs
    def test_fresh_signatures(self):
        first = signing()
        second = signing()

        self.assertNotEqual(first["Signature"], second["Signature"])


if __name__ == "__main__":
    unittest.main()
