from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

# --- Argon2id KEK derivation ---
def derive_kek(password: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=2,
        hash_len=32,
        type=Type.ID
    )

# --- Wrap MEK with KEK ---
def wrap_mek(kek: bytes, mek: bytes) -> dict:
    nonce = os.urandom(12)
    aesgcm = AESGCM(kek)
    ct = aesgcm.encrypt(nonce, mek, None)
    return {"nonce": nonce, "wrapped_mek": ct}

# --- Unwrap MEK with KEK ---
def unwrap_mek(kek: bytes, nonce: bytes, wrapped_mek: bytes) -> bytes:
    aesgcm = AESGCM(kek)
    return aesgcm.decrypt(nonce, wrapped_mek, None)

# --- Demo multi-user scenario ---
if __name__ == "__main__":
    # Random MEK
    mek = os.urandom(32)

    # User 1
    password1 = "user1pass"
    salt1 = os.urandom(16)
    kek1 = derive_kek(password1, salt1)
    wrapped1 = wrap_mek(kek1, mek)
    print("User1 Wrapped MEK:", wrapped1["wrapped_mek"].hex())

    # User 2
    password2 = "user2pass"
    salt2 = os.urandom(16)
    kek2 = derive_kek(password2, salt2)
    wrapped2 = wrap_mek(kek2, mek)
    print("User2 Wrapped MEK:", wrapped2["wrapped_mek"].hex())

    # Unwrap for user 1
    unwrapped1 = unwrap_mek(kek1, wrapped1["nonce"], wrapped1["wrapped_mek"])
    print("User1 unwrapped MEK matches:", mek == unwrapped1)