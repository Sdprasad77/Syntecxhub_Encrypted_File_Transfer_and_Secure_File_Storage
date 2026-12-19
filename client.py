import socket
import os
import hmac
import hashlib
import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST = '127.0.0.1'
PORT = 65432
KEY_FILE = 'secret.key'
CHUNK_SIZE = 4096  # 4 KB chunks

def load_key():
    with open(KEY_FILE, 'rb') as f:
        return f.read()

def upload_file(filepath):
    if not os.path.exists(filepath):
        print("[-] File not found.")
        return

    key = load_key()
    aesgcm = AESGCM(key)
    filename = os.path.basename(filepath).encode()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, PORT))
        s.sendall(b'UP' + struct.pack('!I', len(filename)) + filename)

        with open(filepath, 'rb') as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                
                # Encrypt chunk with unique 12-byte nonce
                nonce = os.urandom(12)
                ciphertext = nonce + aesgcm.encrypt(nonce, chunk, None)
                
                # Generate HMAC for the encrypted payload
                mac = hmac.new(key, ciphertext, hashlib.sha256).digest()
                
                # Send length + HMAC + encrypted chunk
                s.sendall(struct.pack('!I', len(ciphertext)) + mac + ciphertext)
        
        # Send EOF signal
        s.sendall(struct.pack('!I', 0))
        response = s.recv(1024).decode()
        print(f"[Server]: {response}")

def download_file(filename, save_path):
    key = load_key()
    aesgcm = AESGCM(key)
    fname_bytes = filename.encode()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, PORT))
        s.sendall(b'DN' + struct.pack('!I', len(fname_bytes)) + fname_bytes)

        with open(save_path, 'wb') as f:
            while True:
                raw_len = s.recv(4)
                if not raw_len:
                    break
                chunk_len = struct.unpack('!I', raw_len)[0]
                if chunk_len == 0:
                    break

                received_mac = s.recv(32)
                encrypted_chunk = b''
                while len(encrypted_chunk) < chunk_len:
                    packet = s.recv(chunk_len - len(encrypted_chunk))
                    if not packet:
                        break
                    encrypted_chunk += packet

                # Verify HMAC before decrypting
                expected_mac = hmac.new(key, encrypted_chunk, hashlib.sha256).digest()
                if not hmac.compare_digest(expected_mac, received_mac):
                    print("[-] ERROR: File corrupted or tampered with during transit!")
                    return

                # Extract nonce and decrypt
                nonce = encrypted_chunk[:12]
                ciphertext = encrypted_chunk[12:]
                plaintext = aesgcm.decrypt(nonce, ciphertext, None)
                f.write(plaintext)

        print(f"[+] File safely retrieved and decrypted to: {save_path}")

if __name__ == "__main__":
    choice = input("Choose action - (1) Upload or (2) Download: ").strip()
    if choice == '1':
        path = input("Enter path of file to upload: ").strip()
        upload_file(path)
    elif choice == '2':
        fname = input("Enter filename on server to download: ").strip()
        out_path = input("Enter destination path to save decrypted file: ").strip()
        download_file(fname, out_path)
