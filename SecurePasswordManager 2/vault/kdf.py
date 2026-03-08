from argon2.low_level import hash_secret_raw, Type

# Final, tuned parameters (DO NOT CHANGE)
ARGON2_TIME_COST = 32
ARGON2_MEMORY_COST = 65536  # 64 MB
ARGON2_PARALLELISM = 2
ARGON2_HASH_LEN = 32


def derive_kek(password: str, salt: bytes) -> bytes:
    """
    Derive a Key Encryption Key (KEK) from a password using Argon2id.
    """
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=ARGON2_HASH_LEN,
        type=Type.ID,
    )