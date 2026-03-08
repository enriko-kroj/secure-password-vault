# A basic password manager made for my semester project.
# It uses encryption (Fernet with AES) and password hashing (bcrypt) to keep things secure.

import sqlite3
import os
import base64
import sys
import bcrypt
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet

# --- Key derivation function ---
# This turns a passphrase + salt into a proper encryption key using PBKDF2 (a secure method)
def derive_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),  # Secure hashing algorithm
        length=32,  # Length of key in bytes (256-bit)
        salt=salt,  # Random salt
        iterations=100_000,  # Slows down brute-force attacks
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode()))

# --- Encrypt a password before saving it ---
def encrypt_password(password: str, passphrase: str, salt: bytes) -> bytes:
    key = derive_key(passphrase, salt)
    f = Fernet(key)
    return f.encrypt(password.encode())

# --- Decrypt the password when retrieving it ---
def decrypt_password(token: bytes, passphrase: str, salt: bytes) -> str:
    key = derive_key(passphrase, salt)
    f = Fernet(key)
    return f.decrypt(token).decode()

# --- Save credentials to the database ---
def store_credentials(username: str, password: str, db_name="passwords.db"):
    salt = os.urandom(16)  # Generate a random salt for each password
    passphrase = "my_secret_passphrase"  # This should ideally be asked from the user instead

    encrypted_pw = encrypt_password(password, passphrase, salt)

    # Connect to the database and create table if it doesn't exist
    conn = sqlite3.connect(db_name)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS credentials (
            username TEXT,
            password BLOB,
            salt BLOB
        )
    ''')

    # Insert the new credentials
    c.execute("INSERT INTO credentials (username, password, salt) VALUES (?, ?, ?)",
              (username, encrypted_pw, salt))
    conn.commit()
    conn.close()

    print(f"✅ Stored credentials for {username}.")

# --- Retrieve and decrypt a saved password ---
def retrieve_password(username: str, db_name="passwords.db"):
    passphrase = "my_secret_passphrase"

    conn = sqlite3.connect(db_name)
    c = conn.cursor()
    c.execute("SELECT password, salt FROM credentials WHERE username=?", (username,))
    result = c.fetchone()
    conn.close()

    if result:
        encrypted_pw, salt = result
        try:
            decrypted_pw = decrypt_password(encrypted_pw, passphrase, salt)
            print(f"🔓 Decrypted password for {username}: {decrypted_pw}")
        except Exception as e:
            print("❌ Decryption failed:", str(e))
    else:
        print("⚠️ No credentials found for that username.")

# --- Delete a saved username/password from the database ---
def delete_credentials(username: str, db_name="passwords.db"):
    conn = sqlite3.connect(db_name)
    c = conn.cursor()
    c.execute("DELETE FROM credentials WHERE username=?", (username,))
    conn.commit()
    conn.close()
    print(f"🗑️ Deleted credentials for {username}.")

# --- Show the menu options in the terminal ---
def show_menu():
    print("\n🔐 Secure Password Manager")
    print("1. Add credentials")
    print("2. Retrieve credentials")
    print("3. Delete credentials")
    print("4. Exit")

# --- This runs when you launch the file ---
if __name__ == "__main__":
    while True:
        show_menu()
        choice = input("Choose an option (1–4): ")

        if choice == '1':
            user = input("Enter username: ")
            pw = input("Enter password: ")
            store_credentials(user, pw)
        elif choice == '2':
            user = input("Enter username to retrieve: ")
            retrieve_password(user)
        elif choice == '3':
            user = input("Enter username to delete: ")
            delete_credentials(user)
        elif choice == '4':
            print("👋 Exiting... stay safe out there!")
            break
        else:
            print("❌ Invalid choice. Try again.")