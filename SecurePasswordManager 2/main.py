from vault.vault_file import VaultFile
from vault.users import UserManager

v = VaultFile("test.vault")
v.load()

um = UserManager(v)

print("Logging in with old password...")
mek1 = um.login("alice", "newpass")

print("Changing password...")
um.change_password("alice", "newpass", "finalpass")

print("Trying old password again (should fail)...")
try:
    um.login("alice", "newpass")
    print("ERROR: old password still works")
except:
    print("Old password rejected (OK)")

print("Trying new password...")
mek2 = um.login("alice", "finalpass")

print("MEK unchanged:", mek1 == mek2)