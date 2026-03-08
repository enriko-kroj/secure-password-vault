import os
import struct
import time
from vault.crypto import generate_mek, wrap_mek, unwrap_mek
from vault.kdf import derive_kek

# User record format:
# B      -> username length (1 byte)
# 16s    -> salt
# 12s    -> wrapped MEK nonce
# 32s    -> wrapped MEK ciphertext
# 16s    -> wrapped MEK tag
# B      -> failed attempts
# Q      -> lockout timestamp
USER_FMT = "<B16s12s32s16sBQ"

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 30

class UserManager:
    def __init__(self, vault_file):
        self.vault = vault_file

    def _user_offset(self):
        return self.vault.header_size()

    def create_user(self, username: str, password: str):
        if not username or not password:
            raise ValueError("Username and password cannot be empty")

        # Validate UTF-8
        try:
            username.encode("utf-8")
        except Exception:
            raise ValueError("Username must be UTF-8 compatible")

        salt = os.urandom(16)
        kek = derive_kek(password, salt)
        mek = generate_mek()
        nonce, wrapped = wrap_mek(kek, mek)

        tag = wrapped[-16:]
        ct = wrapped[:-16]

        record = struct.pack(
            USER_FMT,
            len(username),
            salt,
            nonce,
            ct,
            tag,
            0,  # failed attempts
            0   # lockout timestamp
        ) + username.encode("utf-8")

        with open(self.vault.path, "ab") as f:
            f.write(record)

        # Update vault header
        self.vault.user_count += 1
        self.vault._rewrite_header()

        # Reload vault so new users are immediately visible
        self.vault.load()

    def login(self, username: str, password: str) -> bytes:
        with open(self.vault.path, "r+b") as f:
            f.seek(self._user_offset())
            for _ in range(self.vault.user_count):
                base = f.read(struct.calcsize(USER_FMT))
                if not base:
                    break

                unpacked = struct.unpack(USER_FMT, base)
                name_len = unpacked[0]
                salt = unpacked[1]
                nonce = unpacked[2]
                ct = unpacked[3]
                tag = unpacked[4]
                failed = unpacked[5]
                lockout_until = unpacked[6]

                name_bytes = f.read(name_len)
                name = name_bytes.decode("utf-8", errors="replace")

                if name != username:
                    continue

                current_time = int(time.time())
                if lockout_until > current_time:
                    raise PermissionError("Account locked. Try again later.")

                try:
                    kek = derive_kek(password, salt)
                    mek = unwrap_mek(kek, nonce, ct + tag)
                    # reset failed attempts after successful login
                    self._update_user(username, 0, 0)
                    return mek
                except Exception:
                    failed += 1
                    if failed >= MAX_FAILED_ATTEMPTS:
                        lockout_until = int(time.time() + LOCKOUT_SECONDS)
                    else:
                        lockout_until = 0
                    self._update_user(username, int(failed), int(lockout_until))
                    raise PermissionError("Invalid password")

        raise KeyError("User not found")

    def change_password(self, username: str, old_pw: str, new_pw: str):
        mek = self.login(username, old_pw)  # unwrap MEK first

        salt = os.urandom(16)
        kek = derive_kek(new_pw, salt)
        nonce, wrapped = wrap_mek(kek, mek)

        tag = wrapped[-16:]
        ct = wrapped[:-16]

        self._replace_user(username, salt, nonce, ct, tag)

    # --- INTERNAL METHODS ---
    def _update_user(self, username, failed, lockout):
        self._replace_user(username, None, None, None, None, failed, lockout)

    def _replace_user(self, username, salt=None, nonce=None, ct=None, tag=None, failed=0, lockout=0):
        with open(self.vault.path, "r+b") as f:
            f.seek(self._user_offset())
            for _ in range(self.vault.user_count):
                pos = f.tell()
                base = f.read(struct.calcsize(USER_FMT))
                if not base:
                    break
                unpacked = struct.unpack(USER_FMT, base)
                name_len = unpacked[0]
                name_bytes = f.read(name_len)
                name = name_bytes.decode("utf-8", errors="replace")

                if name != username:
                    continue

                new_salt = salt if salt is not None else unpacked[1]
                new_nonce = nonce if nonce is not None else unpacked[2]
                new_ct = ct if ct is not None else unpacked[3]
                new_tag = tag if tag is not None else unpacked[4]

                record = struct.pack(
                    USER_FMT,
                    name_len,
                    new_salt,
                    new_nonce,
                    new_ct,
                    new_tag,
                    int(failed),
                    int(lockout)
                ) + name.encode("utf-8")

                f.seek(pos)
                f.write(record)
                return
