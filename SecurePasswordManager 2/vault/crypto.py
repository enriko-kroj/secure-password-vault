import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Constants
MEK_SIZE = 32          # 256-bit
NONCE_SIZE = 12        # Required for AES-GCM
TAG_SIZE = 16          # Auth tag size (implicit in AESGCM)


def generate_mek() -> bytes:
    """Generate a random Master Encryption Key (MEK)."""
    return os.urandom(MEK_SIZE)


def encrypt_aead(key: bytes, plaintext: bytes, aad: bytes = None) -> tuple:
    """
    Encrypt data using AES-GCM.
    Returns (nonce, ciphertext)
    """
    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt_aead(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = None) -> bytes:
    """
    Decrypt AES-GCM encrypted data.
    Raises exception on authentication failure.
    """
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)


def wrap_mek(kek: bytes, mek: bytes) -> tuple:
    """
    Wrap (encrypt) the MEK using a KEK.
    """
    return encrypt_aead(kek, mek)


def unwrap_mek(kek: bytes, nonce: bytes, wrapped_mek: bytes) -> bytes:
    """
    Unwrap (decrypt) the MEK using a KEK.
    """
    return decrypt_aead(kek, nonce, wrapped_mek)

