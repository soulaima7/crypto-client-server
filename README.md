# Secure Client-Server Communication Using Cryptographic Protocols

## 1. Project Overview

This project implements a secure client-server communication system using cryptographic algorithms and different communication protocols.

It aims to demonstrate how data can be exchanged securely between two machines while ensuring confidentiality, integrity, authentication, and secure communication.

The system is developed in Python and runs across two virtual machines:

- **Client VM:** Runs the client application and provides a web interface.
- **Server VM:** Hosts the server application and handles incoming requests.

## 2. Technologies Used

- Python 3
- Flask
- HTTP / HTTPS
- SSH
- Paramiko
- Cryptographic libraries

## 3. Cryptographic Algorithms

The project incorporates the following algorithms:

| Algorithm | Purpose |
|---|---|
| AES | Symmetric encryption and decryption |
| RSA | Asymmetric cryptography |
| ElGamal | Asymmetric encryption |
| Diffie-Hellman | Secure key exchange |
| SHA-256 | Data integrity verification |

The Diffie-Hellman key exchange is used to establish a shared secret, which can be used to derive an AES-256-GCM encryption key.

SHA-256 is used to verify data integrity.

## 4. Communication Protocols

The application supports three communication channels:

### HTTP
Provides communication between the client and server using HTTP requests.

### HTTPS
Uses TLS to secure communication through encryption and server identity verification. The project uses a self-signed certificate for testing.

### SSH
Provides a secure communication channel using SSH, with server host-key verification.

## 5. Seven-Stage Connection Visualization

The client application provides an educational visualization of the connection process.

It displays seven stages, beginning with the TCP three-way handshake:

1. TCP SYN
2. TCP SYN-ACK
3. TCP ACK
4. First protocol-handshake stage
5. Second protocol-handshake stage
6. Third protocol-handshake stage
7. Final protocol-handshake stage

The protocol-specific stages illustrate the connection establishment process for the selected communication channel.

## 6. Project Structure

### Client-side files

```text
projet-crypto-client/
│
├── client.py
├── canaux_client.py
├── crypto_utils.py
├── .gitignore
└── README.md
```

| File | Description |
|---|---|
| `client.py` | Main client application and web interface |
| `canaux_client.py` | Client communication channels |
| `crypto_utils.py` | Cryptographic operations and utilities |
| `.gitignore` | Excludes local files and sensitive information |
| `README.md` | Project documentation |

The server-side implementation is maintained separately during development.

## 7. Network Configuration

The project uses the following network configuration in the current virtual-machine environment:

| Component | Address / Port |
|---|---|
| Client VM | `192.168.199.137` |
| Server VM | `192.168.199.138` |
| Client web interface | `127.0.0.1:5001` |
| HTTP server | `5000` |
| HTTPS server | `5443` |
| SSH server | `2222` |

These addresses are specific to the current virtual-machine test environment and may need to be changed in another environment.

## 8. Running the Client

Navigate to the client project directory:

```bash
cd ~/projet-crypto-client
```

Run the application:

```bash
python3 client.py
```

Open the client interface in a browser:

```text
http://127.0.0.1:5001
```

Configure the server address according to the server VM's network configuration.

## 9. Security Considerations

- Private keys and sensitive credentials should never be committed to the repository.
- Local configuration and fingerprint files are excluded through `.gitignore`.
- HTTPS uses a self-signed certificate in the testing environment.
- SSH server identity is verified using its host key.
- This project is intended for educational and experimental purposes, not as a production-ready security solution.

## 10. Project Goals

The main objectives are to:

- Understand secure client-server communication.
- Implement and experiment with cryptographic algorithms.
- Compare HTTP, HTTPS, and SSH communication channels.
- Demonstrate secure key exchange and data encryption.
- Verify message integrity.
- Visualize TCP and protocol-handshake stages.
- Test communication between two virtual machines.

---
**Project:** Secure Client-Server Communication  
**Language:** Python  
**Repository:** `crypto-client-server`
