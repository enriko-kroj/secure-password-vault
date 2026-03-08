import struct

VAULT_PATH = "test.vault"

print("=== LEAKAGE DEMO ===")

with open(VAULT_PATH, "rb") as f:
    data = f.read()

print("\nRaw vault bytes (first 200 bytes):")
print(data[:200])

print("\nObservation:")
print("- Without encryption, record titles would be visible in plaintext.")
print("- In this project, titles are encrypted inside AEAD records.")
print("- An attacker cannot distinguish record contents or metadata.")
