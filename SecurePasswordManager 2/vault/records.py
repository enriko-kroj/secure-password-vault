import os
import struct
import json
from vault.crypto import encrypt_aead, decrypt_aead

# Record format: 8 bytes ID | 12 bytes nonce | 4 bytes ciphertext length | ciphertext+tag
RECORD_HEADER_FMT = "<Q12sI"  # ID, nonce, length

class RecordManager:
    def __init__(self, vault_file):
        self.vault = vault_file   # vault_file is VaultFile object
        self.records = []
    
    def _records_offset(self):
         user_record_size = 16 + 12 + 32 + 16 + 1 + 8  # matches USER_FMT
         return self.vault.header_size() + self.vault.user_count * user_record_size

    def add_record(self, record_id: int, payload: dict, mek: bytes):
         plaintext = json.dumps(payload).encode("utf-8")
         nonce, ciphertext = encrypt_aead(mek, plaintext)

         with open(self.vault.path, "r+b") as f:
             f.seek(self._records_offset() + len(self.records) * (struct.calcsize(RECORD_HEADER_FMT) + len(ciphertext)))
             f.write(struct.pack(RECORD_HEADER_FMT, record_id, nonce, len(ciphertext)))
             f.write(ciphertext)

         self.records.append(record_id)

    def list_records(self):
        return self.records

    def get_record(self, record_id: int, mek: bytes) -> dict:
         with open(self.vault.path, "rb") as f:
             f.seek(self._records_offset())
             while True:
                 header_bytes = f.read(struct.calcsize(RECORD_HEADER_FMT))
                 if not header_bytes:
                      break
                 rec_id, nonce, length = struct.unpack(RECORD_HEADER_FMT, header_bytes)
                 ciphertext = f.read(length)
                 if rec_id == record_id:
                     plaintext = decrypt_aead(mek, nonce, ciphertext)
                     return json.loads(plaintext.decode("utf-8"))
         raise KeyError("Record not found")

    def delete_record(self, record_id: int):
        if record_id in self.records:
            self.records.remove(record_id)

    def edit_record(self, record_id: int, payload: dict, mek: bytes):
         """
          Overwrite an existing record in-place in the vault file.
          """
         plaintext = json.dumps(payload).encode("utf-8")
         nonce, ciphertext = encrypt_aead(mek, plaintext)

         record_header_size = struct.calcsize(RECORD_HEADER_FMT)

         with open(self.vault.path, "r+b") as f:
             offset = self._records_offset()
             while True:
                 f.seek(offset)
                 header_bytes = f.read(record_header_size)
                 if not header_bytes:
                     raise KeyError("Record not found")

                 rec_id, old_nonce, length = struct.unpack(RECORD_HEADER_FMT, header_bytes)

                 if rec_id == record_id:
                     # overwrite in-place: same header length, new nonce & ciphertext
                     f.seek(offset)
                     f.write(struct.pack(RECORD_HEADER_FMT, record_id, nonce, len(ciphertext)))
                     f.write(ciphertext)
                     return
                 else:
                     f.seek(length, 1)  # skip ciphertext

         raise KeyError("Record not found")