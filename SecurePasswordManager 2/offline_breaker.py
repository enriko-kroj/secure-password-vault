import time
import os
from vault.kdf import derive_kek
from vault.vault_file import VaultFile

# --- CONFIG ---
vault_path = "test.vault"
guess_passwords = ["password123", "123456", "newpass", "alice123"]  # example guesses

# Load vault
vault = VaultFile(vault_path)
vault.load()

# Simulate attacker guessing for each user
user_count = vault.user_count

print(f"Vault has {user_count} user(s). Starting offline breaker demo...")

start_time = time.time()
attempts = 0

for pwd in guess_passwords:
    for i in range(user_count):
        # simulate deriving KEK (Argon2id)
        salt = os.urandom(16)  # attacker does not know real salt; just timing demo
        try:
            _ = derive_kek(pwd, salt)
        except Exception:
            pass
        attempts += 1

end_time = time.time()
elapsed = end_time - start_time
if elapsed == 0:
    elapsed = 0.001

print(f"Total guesses: {attempts}")
print(f"Elapsed time: {elapsed:.2f} sec")
print(f"Guesses per second (simulated): {attempts/elapsed:.2f}")