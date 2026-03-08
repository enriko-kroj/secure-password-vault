import os
import struct

HEADER_FMT = "<4sB16sII"  # MAGIC (4s), VERSION (B), salt (16s), user_count (I), record_count (I)
MAGIC = b"SVLT"
VERSION = 1

class VaultFile:
    def _rewrite_header(self):
         """Update the vault header with current user_count and record_count"""
         header = struct.pack(
             HEADER_FMT,
             MAGIC,
             VERSION,
             self.vault_salt,
             self.user_count,
             self.record_count
         )
         with open(self.path, "r+b") as f:
             f.seek(0)
             f.write(header)
    
    def __init__(self, path):
        self.path = path
        self.vault_salt = None
        self.user_count = 0
        self.record_count = 0

    def create_new(self):
        self.vault_salt = os.urandom(16)
        self.user_count = 0
        self.record_count = 0

        header = struct.pack(
            HEADER_FMT,
            MAGIC,
            VERSION,
            self.vault_salt,
            self.user_count,
            self.record_count
        )

        with open(self.path, "wb") as f:
            f.write(header)

    def load(self):
        with open(self.path, "rb") as f:
            header_data = f.read(struct.calcsize(HEADER_FMT))
            magic, version, salt, user_count, record_count = struct.unpack(HEADER_FMT, header_data)
            if magic != MAGIC:
                raise ValueError("Invalid vault file")
            if version != VERSION:
                raise ValueError("Unsupported vault version")

            self.vault_salt = salt
            self.user_count = user_count
            self.record_count = record_count

    def header_size(self):
        return struct.calcsize(HEADER_FMT)