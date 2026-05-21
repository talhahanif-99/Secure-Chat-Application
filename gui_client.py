# gui_client.py – AMOLED Theme + RSA + Diffie-Hellman Session Key

import socket
import threading
import tkinter as tk
from tkinter import simpledialog, messagebox
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
import base64
import os
from datetime import datetime

# ---------- DH PARAMETERS (same as server) ----------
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

UDP_PORT = 6000
TCP_PORT = 5000


# ---------- AUTO DISCOVER SERVER (UDP BROADCAST) ----------

def find_server():
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp.settimeout(3)

    try:
        udp.bind(("", UDP_PORT))
    except:
        return manual_ip()

    try:
        while True:
            data, addr = udp.recvfrom(1024)
            if data == b"SECURECHAT_SERVER":
                udp.close()
                return addr[0]
    except:
        udp.close()
        return manual_ip()


def manual_ip():
    root = tk.Tk()
    root.withdraw()
    ip = simpledialog.askstring("Server IP", "Enter server IP:")
    root.destroy()
    return ip


# ---------- HELPER: LENGTH-PREFIXED BLOCK IO ----------

def recv_block(sock):
    raw_len = sock.recv(4)
    if not raw_len:
        raise ConnectionError("Server closed during handshake")
    length = int.from_bytes(raw_len, "big")
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("Server closed during handshake")
        data += chunk
    return data


def send_block(sock, data: bytes):
    sock.sendall(len(data).to_bytes(4, "big"))
    sock.sendall(data)


# ---------- MAIN CHAT CLIENT CLASS ----------

class ChatClient:

    def __init__(self):
        self.sock = None
        self.cipher: Fernet | None = None
        self.username = None

        self.root = tk.Tk()
        self.root.title("AMOLED Chat")
        self.root.geometry("500x720")
        self.root.configure(bg="#000000")

        self.build_ui()
        self.root.after(100, self.connect_to_server)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.mainloop()

    # ---------- UI ----------

    def build_ui(self):
        header = tk.Frame(self.root, bg="#0a0a0a", height=60)
        header.pack(fill=tk.X)

        self.chat_title = tk.Label(
            header, text="Chat",
            bg="#0a0a0a", fg="#24f27c",
            font=("Segoe UI", 16, "bold")
        )
        self.chat_title.pack(side=tk.LEFT, padx=12, pady=12)

        self.status_label = tk.Label(
            header, text="• Connecting",
            bg="#0a0a0a", fg="#888888",
            font=("Segoe UI", 10)
        )
        self.status_label.pack(side=tk.LEFT, padx=10)

        outer = tk.Frame(self.root, bg="#000000")
        outer.pack(fill=tk.BOTH, expand=True)

        self.canvas = tk.Canvas(outer, bg="#000000", highlightthickness=0)
        self.canvas.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)

        scrollbar = tk.Scrollbar(outer, command=self.canvas.yview)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.canvas.configure(yscrollcommand=scrollbar.set)

        self.frame = tk.Frame(self.canvas, bg="#000000")
        self.canvas.create_window((0, 0), window=self.frame, anchor="nw")

        self.frame.bind(
            "<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        )

        bottom = tk.Frame(self.root, bg="#0a0a0a")
        bottom.pack(fill=tk.X, side=tk.BOTTOM)

        self.entry = tk.Entry(
            bottom,
            bg="#111111", fg="#24f27c",
            font=("Segoe UI", 12),
            relief=tk.FLAT,
            insertbackground="#24f27c"
        )
        self.entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=10, pady=10)
        self.entry.bind("<Return>", self.send_message)

        send_btn = tk.Button(
            bottom,
            text="Send",
            bg="#24f27c", fg="black",
            font=("Segoe UI", 11, "bold"),
            relief=tk.FLAT,
            command=lambda: self.send_message(None)
        )
        send_btn.pack(side=tk.RIGHT, padx=10)

    # ---------- NETWORK CONNECT + HANDSHAKE ----------

    def connect_to_server(self):
        self.username = simpledialog.askstring("Your Name", "Enter name:")
        if not self.username:
            self.root.destroy()
            return

        self.chat_title.config(text=f"{self.username} – Chat")

        ip = find_server()
        if not ip:
            messagebox.showerror("Error", "No server found.")
            self.root.destroy()
            return

        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((ip, TCP_PORT))
        except Exception as e:
            messagebox.showerror("Error", f"Unable to connect:\n{e}")
            self.root.destroy()
            return

        try:
            self.cipher = self.perform_handshake(self.sock)
        except Exception as e:
            messagebox.showerror("Handshake Error", str(e))
            self.root.destroy()
            return

        self.status_label.config(text="• Connected", fg="#24f27c")
        self.add_system_message(f"Connected to {ip}")

        threading.Thread(target=self.receive_loop, daemon=True).start()

    def perform_handshake(self, sock) -> Fernet:
        # Receive pubkey, A, signature
        pub_pem = recv_block(sock)
        A_bytes = recv_block(sock)
        signature = recv_block(sock)

        # Load server RSA public key
        public_key = serialization.load_pem_public_key(pub_pem)

        # Verify signature on A
        public_key.verify(
            signature,
            A_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

        A = int(A_bytes.decode("ascii"))
        print("[HANDSHAKE] Server RSA verified in GUI client.")

        # Choose private b and compute B
        import secrets
        b = secrets.randbits(256)
        B = pow(G, b, P)
        B_bytes = str(B).encode("ascii")

        send_block(sock, B_bytes)

        shared_secret = pow(A, b, P)
        secret_bytes = shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8, "big")

        digest = hashes.Hash(hashes.SHA256())
        digest.update(secret_bytes)
        key_bytes = digest.finalize()
        fernet_key = base64.urlsafe_b64encode(key_bytes)
        cipher = Fernet(fernet_key)
        print("[HANDSHAKE] Session key ready (GUI).")
        return cipher

    # ---------- RECEIVE LOOP ----------

    def receive_loop(self):
        while True:
            try:
                data = self.sock.recv(4096)
                if not data:
                    break

                try:
                    plaintext = self.cipher.decrypt(data).decode("utf-8")
                except Exception as e:
                    print("[GUI DECRYPT ERROR]", e)
                    continue

                self.add_message_bubble(plaintext, from_me=False)
            except:
                break

        self.add_system_message("Disconnected")
        self.status_label.config(text="• Offline", fg="#888888")

    # ---------- SEND MESSAGE ----------

    def send_message(self, event):
        text = self.entry.get().strip()
        if not text or not self.cipher:
            return

        composed = f"{self.username}: {text}"
        enc = self.cipher.encrypt(composed.encode("utf-8"))
        try:
            self.sock.sendall(enc)
        except Exception as e:
            messagebox.showerror("Send Failed", str(e))
            return

        # Show own text (without username prefix) locally
        self.add_message_bubble(text, from_me=True)
        self.entry.delete(0, tk.END)

    # ---------- SYSTEM MESSAGE ----------

    def add_system_message(self, text):
        lbl = tk.Label(
            self.frame,
            text=text,
            bg="#000000",
            fg="#555555",
            font=("Segoe UI", 9, "italic")
        )
        lbl.pack(pady=3, anchor="center")
        self.scroll_bottom()

    # ---------- CHAT BUBBLES ----------

    def add_message_bubble(self, text, from_me):

        row = tk.Frame(self.frame, bg="#000000")

        if from_me:
            bubble_color = "#141414"
            text_color = "#24f27c"
            row.pack(fill="x", pady=4, anchor="e")
            side = "right"
            padx = (0, 10)
        else:
            bubble_color = "#0a1f1a"
            text_color = "#30ffa4"
            row.pack(fill="x", pady=4, anchor="w")
            side = "left"
            padx = (10, 0)

        bubble = tk.Frame(row, bg=bubble_color, padx=14, pady=10)
        bubble.pack(side=side, padx=padx)

        msg_lbl = tk.Label(
            bubble,
            text=text,
            bg=bubble_color,
            fg=text_color,
            font=("Segoe UI", 12),
            wraplength=320,
            justify="left"
        )
        msg_lbl.pack(anchor="w")

        ts_label = tk.Label(
            bubble,
            text=datetime.now().strftime("%H:%M"),
            bg=bubble_color,
            fg="#888888",
            font=("Segoe UI", 8)
        )
        ts_label.pack(anchor="e")

        self.scroll_bottom()

    # ---------- SCROLL ----------

    def scroll_bottom(self):
        self.canvas.update_idletasks()
        self.canvas.yview_moveto(1.0)

    # ---------- CLOSE ----------

    def on_close(self):
        try:
            if self.sock:
                self.sock.close()
        except:
            pass
        self.root.destroy()


if __name__ == "__main__":
    ChatClient()
