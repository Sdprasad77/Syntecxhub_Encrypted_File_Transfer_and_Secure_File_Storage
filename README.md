# Syntecxhub_Encrypted_File_Transfer

A secure client-server file transfer and storage system built in Python for the **Syntecxhub Cybersecurity Internship**. This project ensures end-to-end confidentiality and integrity using **AES-256-GCM** encryption and **SHA-256 HMAC** authentication.

## Features
- **Client-Side Encryption:** Splits files into 4KB chunks and encrypts each chunk locally using AES-256-GCM with a unique 96-bit nonce before transmission.
- **Integrity Verification:** Signs every encrypted chunk with HMAC-SHA256 and verifies digests on both ends (`hmac.compare_digest`) to detect tampering or corruption.
- **Encrypted Storage at Rest:** The server stores ciphertext directly on disk (`server_storage/`) without ever decrypting user files.
- **Safe Retrieval:** Allows clients to request stored files, verifies chunk integrity during download, and decrypts them back to their original format.

## Project Structure
```text
Syntecxhub_Encrypted_File_Transfer/
├── server.py        # Handles encrypted chunk reception, HMAC verification, and disk storage
├── client.py        # Handles file chunking, AES-GCM encryption/decryption, and HMAC signing
├── .gitignore       # Excludes secret.key, server_storage/, and local test files
└── README.md        # Project documentation and threat model analysis
```

## Setup & Usage

### 1. Install Dependencies
```bash
pip install cryptography
```

### 2. Start the Server
Run the server first. It will automatically generate a 256-bit `secret.key` and create the `server_storage/` directory:
```bash
python server.py
```

### 3. Run the Client (Upload / Download)
In a separate terminal, run the client and follow the interactive prompts:
```bash
python client.py
```
- **Option 1 (Upload):** Enter the path of a local file to encrypt and send to the server.
- **Option 2 (Download):** Enter the filename stored on the server and a destination path to save the decrypted file.

## Threat Model & Mitigations

| Threat | Security Risk | Implemented Mitigation |
| :--- | :--- | :--- |
| **Man-in-the-Middle (MITM) & Tampering** | Attackers intercepting network traffic could read sensitive files or alter bytes in transit. | Chunks are encrypted with **AES-256-GCM** and authenticated with **SHA-256 HMAC**. Any bit modification causes `hmac.compare_digest()` to reject the transfer immediately. *(Production note: Wrap sockets in TLS 1.3 via Python's `ssl` module for transport-layer security).* |
| **Server-Side Data Breach (At-Rest Exposure)** | Unauthorized access to the server's hard drive could expose stored user files. | Zero-knowledge storage design: files are encrypted on the client before upload and stored strictly as ciphertext (`.enc`). Without the client's `secret.key`, the server files are unreadable. |
| **Key Compromise / Exposure** | Hardcoding encryption keys in source code exposes them if pushed to public repositories. | Symmetric keys are isolated in an external `secret.key` file excluded via `.gitignore`. In multi-user production environments, session keys should be negotiated via **ECDH key exchange** or managed using a **KMS**. |
