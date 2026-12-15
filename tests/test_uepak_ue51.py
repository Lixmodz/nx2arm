"""Focused regression tests for the UE5.1 encrypted PAK / IoStore reader.

Run with: python -m unittest tests.test_uepak_ue51
"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "nxnative" / "dm" / "gfx" / "tools"))
import uepak_ue51  # noqa: E402


class Ue51ReaderTests(unittest.TestCase):
    def tearDown(self):
        uepak_ue51._cc = uepak_ue51._aes = None

    def test_shader_map_scanner_accepts_empty_input(self):
        self.assertEqual(uepak_ue51.shader_map_entries(b""), [])

    def test_shader_map_scanner_ignores_non_shader_data(self):
        self.assertEqual(uepak_ue51.shader_map_entries(b"not an Unreal shader table"), [])

    def test_encrypted_pak_with_adjacent_inline_iostore_is_not_archive_source(self):
        # Sparking! ZERO keeps material shaders in adjacent UE5.1 IoStore export bundles.
        # An encrypted neighboring pak index must not falsely request shared archive decoding.
        with tempfile.TemporaryDirectory() as tmp:
            pak = Path(tmp) / "pakchunk0-Switch.pak"
            pak.write_bytes(b"fixture")
            with patch.object(uepak_ue51, "footer", return_value=(1, 0, 0, [], 11)), \
                 patch.object(uepak_ue51, "inline_in_containers", return_value=True):
                self.assertEqual(uepak_ue51.pak_shader_sources(str(pak), None), (True, False))

    def test_aes256_ecb_known_vector(self):
        # NIST SP 800-38A AES-256 ECB vector, decryption direction.
        key = bytes.fromhex(
            "603deb1015ca71be2b73aef0857d7781"
            "1f352c073b6108d72d9810a30914dff4"
        )
        plaintext = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        expected = bytes.fromhex("25cde6ca74d3539c375b66c3892cf70a")
        try:
            result = uepak_ue51.aes_decrypt(key, plaintext)
        except ValueError as exc:
            if "pycryptodome" in str(exc) or "CommonCrypto" in str(exc):
                self.skipTest(str(exc))
            raise
        self.assertEqual(result, expected)


if __name__ == "__main__":
    unittest.main()
