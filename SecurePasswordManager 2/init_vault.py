from vault.vault_file import VaultFile
from vault.users import UserManager

VAULT_PATH = "test.vault"

vault = VaultFile(VAULT_PATH)
vault.create_new()

um = UserManager(vault)

um.create_user("alice", "finalpass")
um.create_user("bob", "bobpass")
um.create_user("carol", "carolpass")

print("Vault created and initialized with users: alice, bob, carol")