from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

# --- Helper function to encrypt ---
def encrypt_record(key: bytes, plaintext: bytes) -> dict:
    """
    Encrypt a single record using AES-GCM AEAD
    Returns: dict with nonce, ciphertext, tag
    """
    nonce = os.urandom(12)  # 96-bit nonce
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext, None)  # AEAD: associated_data=None
    return {"nonce": nonce, "ciphertext": ct}

# --- Helper function to decrypt ---
def decrypt_record(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """
    Decrypt a single record using AES-GCM AEAD
    Throws exception if tampered
    """
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)

# --- Demo ---
if __name__ == "__main__":
    # Using the KEK you generated before (just for demo)
    key = os.urandom(32)  # In real vault, use MEK here
    data = b"My super secret password entry"

    encrypted = encrypt_record(key, data)
    print("Nonce (hex):", encrypted["nonce"].hex())
    print("Ciphertext+Tag (hex):", encrypted["ciphertext"].hex())

    decrypted = decrypt_record(key, encrypted["nonce"], encrypted["ciphertext"])
    print("Decrypted:", decrypted.decode())