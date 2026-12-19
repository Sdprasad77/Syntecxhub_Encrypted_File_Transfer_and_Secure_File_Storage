import socket
import os
import hmac
import hashlib
import struct

HOST = '127.0.0.1'
PORT = 65432
STORAGE_DIR = 'server_storage'
KEY_FILE = 'secret.key'

os.makedirs(STORAGE_DIR, exist_ok=True)

def load_key():
    if not os.path.exists(KEY_FILE):
        with open(KEY_FILE, 'wb') as f:
            f.write(os.urandom(32)) # 256-bit key
    with open(KEY_FILE, 'rb') as f:
        return f.read()

SECRET_KEY = load_key()

def verify_hmac(data, received_mac):
    expected_mac = hmac.new(SECRET_KEY, data, hashlib.sha256).digest()
    return hmac.compare_digest(expected_mac, received_mac)

def handle_client(conn):
    try:
        # Read command: 'UP' (Upload) or 'DN' (Download)
        cmd = conn.recv(2).decode()
        filename_len = struct.unpack('!I', conn.recv(4))[0]
        filename = os.path.basename(conn.recv(filename_len).decode())
        filepath = os.path.join(STORAGE_DIR, filename + ".enc")

        if cmd == 'UP':
            with open(filepath, 'wb') as f:
                while True:
                    # Read chunk size (4 bytes)
                    raw_len = conn.recv(4)
                    if not raw_len:
                        break
                    chunk_len = struct.unpack('!I', raw_len)[0]
                    if chunk_len == 0:  # End of file signal
                        break
                    
                    # Read HMAC (32 bytes) + Encrypted Chunk
                    received_mac = conn.recv(32)
                    encrypted_chunk = b''
                    while len(encrypted_chunk) < chunk_len:
                        packet = conn.recv(chunk_len - len(encrypted_chunk))
                        if not packet:
                            break
                        encrypted_chunk += packet

                    if not verify_hmac(encrypted_chunk, received_mac):
                        conn.sendall(b"ERROR: Integrity check failed!")
                        return
                    
                    # Store encrypted chunk length + data on disk
                    f.write(struct.pack('!I', len(encrypted_chunk)) + encrypted_chunk)
            conn.sendall(b"SUCCESS: File uploaded and stored securely.")

        elif cmd == 'DN':
            if not os.path.exists(filepath):
                conn.sendall(struct.pack('!I', 0))
                return
            
            with open(filepath, 'rb') as f:
                while True:
                    raw_len = f.read(4)
                    if not raw_len:
                        break
                    chunk_len = struct.unpack('!I', raw_len)[0]
                    encrypted_chunk = f.read(chunk_len)
                    mac = hmac.new(SECRET_KEY, encrypted_chunk, hashlib.sha256).digest()
                    
                    conn.sendall(struct.pack('!I', chunk_len) + mac + encrypted_chunk)
            # Send EOF signal
            conn.sendall(struct.pack('!I', 0))
    finally:
        conn.close()

def start_server():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT))
        s.listen()
        print(f"[*] Secure Storage Server listening on {HOST}:{PORT}...")
        while True:
            conn, addr = s.accept()
            print(f"[+] Connected by {addr}")
            handle_client(conn)

if __name__ == "__main__":
    start_server()
