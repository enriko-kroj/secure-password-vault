# Secure Password Vault

A production-grade multi-user encrypted password manager built across two 
consecutive Bachelor Semester Projects at the University of Luxembourg, 
supervised by Prof. Saleh Nikooroo.

## Features
- AES-256-GCM authenticated encryption for all stored records
- Two-level key hierarchy: Argon2id-derived KEK wraps a shared MEK per user
- Custom versioned binary vault file format with full specification
- Multi-user support with per-user encrypted master key storage
- Brute-force lockout after 5 failed attempts with time-based ban
- GUI with auto-lock timer and clipboard auto-clear after 5 seconds
- Property-based test suite (pytest + hypothesis)

## Tech Stack
Python, cryptography (AES-GCM), argon2-cffi, SQLite, Tkinter

## Security Design
The vault uses a two-level key hierarchy. Each user's master password 
derives a Key Encryption Key (KEK) via Argon2id (64MB memory, 3 iterations). 
The KEK wraps a shared Master Encryption Key (MEK), meaning password changes 
never require re-encrypting vault contents. All records are encrypted 
independently with unique random nonces.

## Setup
```bash
pip install -r requirements.txt
python main.py
```

## Academic Context
BSP-2 grade: 19/20 BSP-3 grade: 15.5/20 — University of Luxembourg, 2024–2025
