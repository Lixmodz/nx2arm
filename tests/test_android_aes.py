import unittest

from aes import decrypt


class AndroidAesTests(unittest.TestCase):
    def test_aes128_ecb_nist_vector(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        encrypted = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        expected = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(decrypt(key, encrypted), expected)

    def test_aes128_cbc_nist_vector(self):
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        encrypted = bytes.fromhex("7649abac8119b246cee98e9b12e9197d")
        expected = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        self.assertEqual(decrypt(key, encrypted, iv), expected)


if __name__ == "__main__":
    unittest.main()
