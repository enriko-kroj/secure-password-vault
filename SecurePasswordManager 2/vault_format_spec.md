# Secure Password Vault – File Format Specification (Version 1)

## 1. Overview

This document defines the on-disk file format for the Secure Password Vault
developed as part of the Bachelor Semester Project (BSP2). The vault is designed
to securely store encrypted password entries for multiple users in a single file.
All sensitive data is protected using modern cryptographic primitives.

The file format described here represents version 1 of the vault layout and is
intended to be forward-compatible with future versions through explicit versioning.

---

## 2. Threat Model

### In-Scope Threats
- Offline attacker with full read/write access to the vault file
- Brute-force password guessing
- File tampering and data corruption

### Out-of-Scope Threats
- Compromised operating system
- Malware or keyloggers
- Physical memory attacks

---

## 3. Cryptographic Overview

The vault uses a two-level key hierarchy:

- A **Key Encryption Key (KEK)** is derived from a user's master password using Argon2id.
- A randomly generated **Master Encryption Key (MEK)** encrypts all vault records.
- The MEK is wrapped (encrypted) using the KEK and stored in the vault header.

Authenticated Encryption with Associated Data (AEAD) is used to ensure both
confidentiality and integrity of stored data.

---

## 4. File Structure Overview

The vault file consists of three main sections:

1. File Header
2. User Table
3. Encrypted Records

All multi-byte integers are stored in little-endian format.

---

## 5. File Header

| Offset | Size (bytes) | Field Name       | Description                                  |
|------:|-------------:|------------------|----------------------------------------------|
| 0     | 4            | Magic Bytes      | ASCII "SPV2" (0x53 0x50 0x56 0x32)            |
| 4     | 1            | Version          | File format version (0x01)                   |
| 5     | 2            | Header Length    | Total header size in bytes                   |

---

## 6. User Table

Each user entry contains the information required to derive a KEK and unwrap
the Master Encryption Key (MEK).

| Field Name        | Size (bytes) | Description |
|------------------|-------------:|-------------|
| User ID          | 16           | Random user identifier (UUID) |
| Salt             | 16           | Argon2id salt |
| Argon2 Time Cost | 4            | Iteration count |
| Argon2 Memory    | 4            | Memory cost in KB |
| Argon2 Parallel  | 4            | Parallelism factor |
| Wrapped MEK      | Variable     | AEAD-encrypted MEK |

---

## 7. Master Encryption Key Wrapping

The Master Encryption Key (MEK) is a randomly generated 256-bit key. For each user,
the MEK is encrypted using an AEAD scheme with a KEK derived from the user's
password.

This design allows password changes without re-encrypting the vault contents.

---

## 8. Record Format

Each vault record is encrypted independently using AEAD.

| Field Name | Size (bytes) | Description |
|-----------|-------------:|-------------|
| Nonce     | 12           | Unique per record |
| Ciphertext| Variable     | Encrypted entry data |
| Auth Tag  | 16           | Authentication tag |

---

## 9. Nonce Generation and Uniqueness

A fresh cryptographically secure random nonce is generated for each record.
Nonces are never reused with the same encryption key.

Nonce reuse is prevented by random generation combined with uniqueness checks
during insertion.

---

## 10. Error Handling and Tamper Detection

Any authentication failure during decryption results in immediate termination
of vault processing. Corrupted or modified files are rejected and no partial
data is returned to the user.

---

## 11. Example Layout

| Byte Offset | Field |
|------------:|-------|
| 0–3         | Magic Bytes ("SPV2") |
| 4           | Version |
| 5–6         | Header Length |
| 7–...       | User Table |
| ...         | Encrypted Records |

---

## 12. Future Extensions

Future versions may include:
- Record versioning
- Key rotation
- Encrypted metadata
- Cloud synchronization