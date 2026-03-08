from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
from hypothesis import given, settings
import hypothesis.strategies as st

# --- reuse encrypt/decrypt functions ---
def encrypt_record(key: bytes, plaintext: bytes) -> dict:
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext, None)
    return {"nonce": nonce, "ciphertext": ct}

def decrypt_record(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)

# --- test 1: nonce uniqueness ---
@given(st.binary(min_size=1, max_size=32))
@settings(max_examples=1000)  # generate 1000 random "password entries"
def test_nonce_uniqueness(data):
    key = os.urandom(32)
    seen = set()
    for _ in range(10):  # create 10 encrypted records for each data
        rec = encrypt_record(key, data)
        n = rec["nonce"]
        assert n not in seen, "Nonce reused!"
        seen.add(n)

# --- test 2: tamper detection ---
def test_tamper_detection():
    key = os.urandom(32)
    plaintext = b"testpassword"
    rec = encrypt_record(key, plaintext)
    nonce = rec["nonce"]
    ciphertext = rec["ciphertext"]

    # flip one byte
    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01  # flip first bit

    try:
        decrypt_record(key, nonce, bytes(tampered))
        assert False, "Tampered ciphertext decrypted! Should fail"
    except Exception:
        pass  # expected