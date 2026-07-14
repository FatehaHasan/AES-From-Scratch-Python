"""FIPS-197 Appendix C known-answer tests; uses only Python's standard library."""
import unittest

from aes import AES


class AESTest(unittest.TestCase):
    plaintext = bytes.fromhex("00112233445566778899AABBCCDDEEFF")

    def test_fips_197_vectors(self) -> None:
        vectors = (
            ("000102030405060708090A0B0C0D0E0F", "69C4E0D86A7B0430D8CDB78070B4C55A"),
            ("000102030405060708090A0B0C0D0E0F1011121314151617", "DDA97CA4864CDFE06EAF70A0EC0D7191"),
            ("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "8EA2B7CA516745BFEAFC49904B496089"),
        )
        for key_hex, cipher_hex in vectors:
            with self.subTest(key_size=len(key_hex) * 4):
                aes = AES(bytes.fromhex(key_hex))
                ciphertext = aes.encrypt_block(self.plaintext)
                self.assertEqual(ciphertext.hex().upper(), cipher_hex)
                self.assertEqual(aes.decrypt_block(ciphertext), self.plaintext)


if __name__ == "__main__":
    unittest.main()
