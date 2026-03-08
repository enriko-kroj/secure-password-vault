from vault.vault_file import VaultFile
from vault.users import UserManager

VAULT_PATH = "test.vault"

# --- Ensure vault exists ---
vault = VaultFile(VAULT_PATH)
try:
    vault.load()
except FileNotFoundError:
    vault.create_new()
    print("Created new vault file.")

um = UserManager(vault)

print("=== Add a new user to the vault ===")
username = input("Enter new username: ").strip()
password = input("Enter password for this user: ").strip()

if not username or not password:
    print("Username and password cannot be empty.")
    exit()

try:
    # Check if username already exists
    try:
        um.login(username, password)
        print(f"User '{username}' already exists!")
    except KeyError:
        # Safe to add
        um.create_user(username, password)
        print(f"User '{username}' added successfully!")
except Exception as e:
    print("Error adding user:", e)

vault.load()  # refresh header after creating user