from argon2.low_level import hash_secret_raw, Type
import os
import time

def derive_kek(password: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=32,
        memory_cost=65536,  # 64 MB
        parallelism=2,
        hash_len=32,
        type=Type.ID
    )

if __name__ == "__main__":
    password = "correct horse battery staple"
    salt = os.urandom(16)

    start = time.time()
    derive_kek(password, salt)
    end = time.time()

    elapsed_ms = (end - start) * 1000
    print(f"Argon2id derivation time: {elapsed_ms:.2f} ms")