"""Cross-platform AES block decryption used by Unreal PAK readers.

The upstream macOS helper uses Apple's CommonCrypto and cannot run in the
Android Python environment. The phone payload already ships PyCryptodome
(aarch64 wheel, see packaging/android-apk/build_assets.py).
"""
from Crypto.Cipher import AES


def decrypt(key, data, iv=None):
    """Decrypt AES-ECB (no IV) or AES-CBC (16-byte IV), without unpadding."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24 or 32 bytes")
    if len(data) % AES.block_size:
        raise ValueError("AES input length must be a multiple of 16 bytes")
    if iv is None:
        cipher = AES.new(key, AES.MODE_ECB)
    else:
        if len(iv) != AES.block_size:
            raise ValueError("AES-CBC IV must be 16 bytes")
        cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.decrypt(data)
