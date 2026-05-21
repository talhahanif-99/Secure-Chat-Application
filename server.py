# server.py – RSA + Diffie-Hellman + Per-Client Fernet Session Keys

import socket
import threading
import time
import os
import secrets

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

HOST = "0.0.0.0"
PORT = 5000           # TCP chat port
BROADCAST_PORT = 6000 # UDP broadcast for auto-discovery

# ---- Diffie–Hellman parameters (simple fixed group) ----
# 2048-bit safe prime from RFC 3526 (Group 14)
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"
    "FFFFFFFFFFFFFFFF",
    16,
)
G = 2

# conn -> Fernet cipher
clients = {}
clients_lock = threading.Lock()

# ---------- RSA KEY MANAGEMENT ----------

PRIV_KEY_FILE = "server_private.pem"
PUB_KEY_FILE = "server_public.pem"


def load_or_create_rsa_keypair():
    if os.path.exists(PRIV_KEY_FILE):
        with open(PRIV_KEY_FILE, "rb") as f:
            private_key = serialization.load_pem_private_key(
                f.read(), password=None
            )
    else:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        with open(PRIV_KEY_FILE, "wb") as f:
            f.write(
                private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.TraditionalOpenSSL,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )

    public_key = private_key.public_key()
    with open(PUB_KEY_FILE, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    return private_key, public_key


PRIVATE_KEY, PUBLIC_KEY = load_or_create_rsa_keypair()


# ---------- UDP BROADCAST (AUTO-DISCOVERY) ----------

def broadcast_server_ip():
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    print("[SERVER] Broadcasting 'SECURECHAT_SERVER' on UDP port", BROADCAST_PORT)
    while True:
        try:
            udp.sendto(b"SECURECHAT_SERVER", ("255.255.255.255", BROADCAST_PORT))
        except Exception:
            pass
        time.sleep(1)


# ---------- DH + RSA HANDSHAKE PER CLIENT ----------

def perform_handshake(conn):
    """
    Steps:
      1. Server sends: [len(pubkey) | pubkey | len(A) | A | len(signature) | signature]
      2. Client sends: [len(B) | B]
      3. Both sides compute shared secret and derive Fernet key.
    """
    # 1) Create server DH private/public
    a = secrets.randbits(256)
    A = pow(G, a, P)
    A_bytes = str(A).encode("ascii")

    # 2) Serialize RSA public key (PEM)
    pub_pem = PUBLIC_KEY.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # 3) Sign DH public value A with RSA private key
    signature = PRIVATE_KEY.sign(
        A_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    def send_block(data: bytes):
        conn.sendall(len(data).to_bytes(4, "big"))
        conn.sendall(data)

    # ---- Send pubkey, A, signature ----
    send_block(pub_pem)
    send_block(A_bytes)
    send_block(signature)

    # ---- Receive client's DH public B ----
    def recv_block():
        raw_len = conn.recv(4)
        if not raw_len:
            raise ConnectionError("Client disconnected during handshake")
        length = int.from_bytes(raw_len, "big")
        data = b""
        while len(data) < length:
            chunk = conn.recv(length - len(data))
            if not chunk:
                raise ConnectionError("Client disconnected during handshake")
            data += chunk
        return data

    B_bytes = recv_block()
    B = int(B_bytes.decode("ascii"))

    # ---- Compute shared secret ----
    shared_secret = pow(B, a, P)
    secret_bytes = shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8, "big")

    # ---- Derive Fernet key using SHA-256 ----
    digest = hashes.Hash(hashes.SHA256())
    digest.update(secret_bytes)
    key_bytes = digest.finalize()  # 32 bytes
    import base64

    fernet_key = base64.urlsafe_b64encode(key_bytes)
    cipher = Fernet(fernet_key)

    print("[HANDSHAKE] Completed DH+RSA session key for client.")
    return cipher


# ---------- HANDLE EACH CLIENT ----------

def handle_client(conn, addr):
    print(f"[NEW CLIENT] {addr}")
    try:
        cipher = perform_handshake(conn)
    except Exception as e:
        print("[HANDSHAKE ERROR]", e)
        conn.close()
        return

    with clients_lock:
        clients[conn] = cipher

    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break

            # decrypt from sender
            try:
                plaintext = cipher.decrypt(data).decode("utf-8")
            except Exception as e:
                print("[DECRYPT ERROR from", addr, "]", e)
                continue

            print(f"[PLAINTEXT from {addr}] {plaintext}")

            # broadcast plaintext to others, re-encrypting with each client's session key
            with clients_lock:
                for other_conn, other_cipher in list(clients.items()):
                    if other_conn is conn:
                        continue
                    try:
                        enc = other_cipher.encrypt(plaintext.encode("utf-8"))
                        other_conn.sendall(enc)
                    except Exception as e:
                        print("[SEND ERROR]", e)

    finally:
        print(f"[DISCONNECTED] {addr}")
        with clients_lock:
            clients.pop(conn, None)
        conn.close()


# ---------- MAIN SERVER ----------

def main():
    print("\n========== SECURE CHAT SERVER (RSA + DH) ==========")
    print("[SERVER] Starting server...")
    print("[SERVER] Listening on TCP port", PORT, "\n")

    threading.Thread(target=broadcast_server_ip, daemon=True).start()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind((HOST, PORT))
    server.listen()
    print("[SERVER] TCP server running. Waiting for clients...")

    while True:
        conn, addr = server.accept()
        threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
