"""Tests for aes_tool.py. Run with:  python3 -m unittest -v test_aes_tool.py"""

import os
import unittest

from cryptography.exceptions import InvalidTag

from aes_tool import HEADER_LEN, decrypt_bytes, encrypt_bytes

PASSWORD = "correct horse battery staple"
DATA = b"Confidential: Q4 staff salary spreadsheet\n" * 50


class TestAESTool(unittest.TestCase):

    def test_round_trip(self):
        """Decrypting with the right password gives back the original data."""
        blob = encrypt_bytes(DATA, PASSWORD)
        self.assertEqual(decrypt_bytes(blob, PASSWORD), DATA)

    def test_ciphertext_does_not_contain_plaintext(self):
        """The plaintext should not appear anywhere in the encrypted file."""
        blob = encrypt_bytes(DATA, PASSWORD)
        self.assertNotIn(b"Confidential", blob)

    def test_same_file_encrypts_differently_each_time(self):
        """A new random salt and nonce means the output is different every time."""
        a = encrypt_bytes(DATA, PASSWORD)
        b = encrypt_bytes(DATA, PASSWORD)
        self.assertNotEqual(a, b)

    def test_wrong_password_fails(self):
        blob = encrypt_bytes(DATA, PASSWORD)
        with self.assertRaises(InvalidTag):
            decrypt_bytes(blob, "wrong password")

    def test_tampered_ciphertext_fails(self):
        """Flipping a single bit in the ciphertext is detected by the GCM tag."""
        blob = bytearray(encrypt_bytes(DATA, PASSWORD))
        blob[HEADER_LEN + 10] ^= 0x01
        with self.assertRaises(InvalidTag):
            decrypt_bytes(bytes(blob), PASSWORD)

    def test_tampered_header_fails(self):
        """The salt is authenticated too, so changing it is detected."""
        blob = bytearray(encrypt_bytes(DATA, PASSWORD))
        blob[8] ^= 0x01
        with self.assertRaises(InvalidTag):
            decrypt_bytes(bytes(blob), PASSWORD)

    def test_truncated_file_fails(self):
        blob = encrypt_bytes(DATA, PASSWORD)
        with self.assertRaises((InvalidTag, ValueError)):
            decrypt_bytes(blob[:-5], PASSWORD)

    def test_not_our_file(self):
        with self.assertRaises(ValueError):
            decrypt_bytes(os.urandom(100), PASSWORD)

    def test_empty_file(self):
        blob = encrypt_bytes(b"", PASSWORD)
        self.assertEqual(decrypt_bytes(blob, PASSWORD), b"")


if __name__ == "__main__":
    unittest.main(verbosity=2)
