from vault.vault_file import VaultFile
from vault.users import UserManager

VAULT_PATH = "test.vault"

# Load the vault
v = VaultFile(VAULT_PATH)
v.load()

um = UserManager(v)

# List of users to test
users = [
    ("alice", "finalpass"),
    ("bob", "bobpass"),
    ("carol", "carolpass")
]

# Test login for each user
for username, password in users:
    try:
        mek = um.login(username, password)
        print(f"{username} login OK, MEK length: {len(mek)}")
    except Exception as e:
        print(f"{username} login FAILED: {e}")