# Secure Chat Application

A secure LAN-based chat application developed in Python using hybrid cryptography techniques including RSA-2048, Diffie–Hellman key exchange, and AES-128 encrypted messaging (Fernet).

## Features

- RSA-2048 server authentication
- Diffie–Hellman secure key exchange
- AES-128 encrypted messaging using Fernet
- GUI and terminal chat clients
- UDP server auto-discovery
- Per-client encrypted session keys
- Multi-client communication
- Modern AMOLED-themed GUI

---

## Technologies Used

- Python
- Socket Programming
- Cryptography Library
- Tkinter
- Multithreading

---

## Project Structure

```bash
SecureChat-RSA-DH/
│
├── server.py
├── client.py
├── gui_client.py
├── server_public.pem
├── requirements.txt
└── README.md
```

---

## Installation

### 1. Clone Repository

```bash
git clone https://github.com/your-username/SecureChat-RSA-DH.git
cd SecureChat-RSA-DH
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

---

## Run the Application

### Start Server

```bash
python server.py
```

### Run GUI Client

```bash
python gui_client.py
```

### Run Terminal Client

```bash
python client.py
```

---

## Security Architecture

The application uses a hybrid encryption model similar to TLS:

1. Server authenticates itself using RSA signatures
2. Diffie–Hellman establishes shared secret keys
3. Shared secret is hashed using SHA-256
4. Fernet (AES-128) encrypts chat messages

---

## Limitations

- Not full end-to-end encryption
- Server can decrypt/re-encrypt messages
- Only server authentication implemented
- No persistent encrypted chat history

---

## Project Highlights

- Secure client-server communication
- Real-time encrypted messaging
- Cryptography implementation in practical networking
- GUI + terminal support

---

## Author

Talha Hanif

---

## License

This project is for educational and learning purposes.