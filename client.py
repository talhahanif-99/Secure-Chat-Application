# client.py – Terminal Client with RSA + Diffie-Hellman Session Key

import socket
import threading
import base64

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

HOST = "127.0.0.1"
PORT = 5000

# Same DH parameters as server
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


def recv_block(sock):
    raw_len = sock.recv(4)
    if not raw_len:
        raise ConnectionError("Server closed connection")
    length = int.from_bytes(raw_len, "big")
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("Server closed connection")
        data += chunk
    return data


def send_block(sock, data: bytes):
    sock.sendall(len(data).to_bytes(4, "big"))
    sock.sendall(data)


def perform_handshake(sock) -> Fernet:
    """
    1. Receive: pubkey, A, signature
    2. Verify signature
    3. Send: B
    4. Derive Fernet key from shared secret
    """
    # 1) receive server RSA public key, DH A, and signature
    pub_pem = recv_block(sock)
    A_bytes = recv_block(sock)
    signature = recv_block(sock)

    # load public key
    public_key = serialization.load_pem_public_key(pub_pem)

    # verify signature over A
    public_key.verify(
        signature,
        A_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    print("[HANDSHAKE] Server RSA verified.")

    A = int(A_bytes.decode("ascii"))

    # 2) choose private b, compute B = g^b mod p
    import secrets

    b = secrets.randbits(256)
    B = pow(G, b, P)
    B_bytes = str(B).encode("ascii")

    send_block(sock, B_bytes)

    # 3) compute shared secret
    shared_secret = pow(A, b, P)
    secret_bytes = shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8, "big")

    # 4) derive Fernet key
    digest = hashes.Hash(hashes.SHA256())
    digest.update(secret_bytes)
    key_bytes = digest.finalize()
    fernet_key = base64.urlsafe_b64encode(key_bytes)
    cipher = Fernet(fernet_key)

    print("[HANDSHAKE] Session key established.")
    return cipher


def receive_messages(sock, cipher: Fernet):
    while True:
        try:
            data = sock.recv(4096)
            if not data:
                break

            try:
                decrypted = cipher.decrypt(data)
                text = decrypted.decode("utf-8")
                print("\n[Friend]:", text)
            except Exception as e:
                print("\n[Error decrypting]:", e)
        except:
            break


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    print("Connected to server.")

    cipher = perform_handshake(sock)

    t = threading.Thread(target=receive_messages, args=(sock, cipher), daemon=True)
    t.start()

    while True:
        msg = input("")
        if msg.lower() == "exit":
            break
        enc = cipher.encrypt(msg.encode("utf-8"))
        sock.sendall(enc)

    sock.close()


if __name__ == "__main__":
    main()
