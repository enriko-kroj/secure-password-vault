from argon2.low_level import hash_secret_raw, Type
import os

def derive_kek(password: str, salt: bytes) -> bytes:
    """
    Derive a Key Encryption Key (KEK) from a password using Argon2id.
    """

    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,  # 64 MB
        parallelism=2,
        hash_len=32,
        type=Type.ID,
    )

if __name__ == "__main__":
    password = "correct horse battery staple"
    salt = os.urandom(16)

    kek = derive_kek(password, salt)
    print("Derived KEK length:", len(kek))
    print("KEK (hex):", kek.hex())