# Secure Client-Server Communication Using Cryptographic Protocols

## 1. Project Overview

This project implements a secure client-server communication system using cryptographic algorithms and communication protocols.

It aims to demonstrate how information can be encrypted, transmitted, received, and decrypted between two machines while exploring different approaches to securing network communications.

The application supports three types of content:
- Text messages
- Images
- Videos

It also provides an educational visualization of the connection establishment process for SSH and HTTPS, including the TCP three-way handshake.

The system is developed in Python and operates across two virtual machines:

- **Client VM:** Encrypts messages and files, selects the communication protocol, and sends encrypted data to the server.
- **Server VM:** Receives encrypted data, stores incoming messages, and provides the necessary cryptographic operations to decrypt them.

## 2. System Architecture

The project follows a client-server architecture involving two virtual machines connected through a virtual network.

```text
          CLIENT VM
    +----------------------+
    |    Client Interface  |
    |       Flask          |
    +----------------------+
              |
    +----------------------+
    |  Cryptographic Layer |
    |                      |
    | AES / RSA / ElGamal  |
    |   Diffie-Hellman     |
    +----------------------+
              |
    +----------------------+
    | Communication Layer  |
    |                      |
    | HTTP / HTTPS / SSH   |
    +----------------------+
              |
         Virtual Network
              |
    +----------------------+
    | Communication Layer  |
    |   HTTP / HTTPS / SSH |
    +----------------------+
              |
    +----------------------+
    |  Cryptographic Layer |
    |                      |
    | Decryption / SHA-256 |
    +----------------------+
              |
    +----------------------+
    |   Server Interface   |
    |        Flask         |
    +----------------------+

          SERVER VM
```

The server generates and stores its private cryptographic keys locally. The client automatically retrieves the corresponding public keys when required.

Private keys never leave the server VM.

## 3. Technologies Used

| Technology | Purpose |
|---|---|
| Python 3 | Main programming language |
| Flask | Client and server web applications |
| PyCryptodome | Cryptographic algorithms and key management |
| Cryptography | TLS certificates and certificate processing |
| Paramiko | SSH-2 communication |
| TCP/IP | Network communication |
| HTML / CSS / JavaScript | Web interfaces |

## 4. Cryptographic Algorithms

The project implements four cryptographic mechanisms.

| Algorithm | Type | Purpose |
|---|---|---|
| AES | Symmetric encryption | Encrypts and decrypts messages and files |
| RSA | Asymmetric encryption | Encrypts data using the server's public key |
| ElGamal | Asymmetric encryption | Provides an alternative public-key encryption mechanism |
| Diffie-Hellman | Key exchange | Establishes a shared secret used for AES-GCM encryption |
| SHA-256 | Cryptographic hash | Verifies data integrity |

### 4.1 AES

AES is used for symmetric encryption.

The application uses AES-GCM, which provides:
- Data confidentiality.
- Authentication of encrypted data.
- Integrity verification through an authentication tag.

For password-based encryption, a cryptographic key is derived from the password.

### 4.2 RSA

RSA is used for asymmetric encryption.

The server generates an RSA key pair:
- Public key: shared with the client.
- Private key: stored exclusively on the server.

RSA uses OAEP padding with SHA-256.

For text messages, RSA encryption is performed block by block.

For images and videos, a hybrid encryption approach is used: RSA protects a randomly generated AES key, while AES-GCM encrypts the actual file.

### 4.3 ElGamal

ElGamal provides another asymmetric encryption mechanism.

The server generates its ElGamal key pair and shares its public parameters with the client.

Like RSA, ElGamal supports:
- Direct block-based encryption for text.
- Hybrid encryption for images and videos using AES-GCM.

### 4.4 Diffie-Hellman

Diffie-Hellman allows the client and server to establish a shared secret without directly transmitting that secret over the network.

The shared secret is processed using HKDF to derive an AES encryption key.

AES-GCM is then used to encrypt and decrypt the content.

### 4.5 SHA-256 Integrity Verification

The application calculates a SHA-256 hash of the original content.

The hash is included inside the encrypted data structure.

After decryption, the server verifies the integrity of the recovered content by comparing its calculated hash with the received hash.

## 5. Supported Communication Protocols

The application supports three communication channels.

### 5.1 HTTP

HTTP provides communication between the client and server without transport-layer encryption.

Characteristics:
- Communication takes place over TCP.
- No TLS or SSH handshake is performed.
- Data is transmitted without transport-layer protection.
- The application payload remains encrypted using the selected cryptographic algorithm.

**Port:** 5000

### 5.2 HTTPS

HTTPS secures HTTP communication using TLS.

The application uses a self-signed TLS certificate for testing.

Characteristics:
- TCP connection establishment.
- TLS handshake.
- Certificate fingerprint verification.
- Encrypted communication after the TLS handshake.
- Protection of HTTP requests and responses.

The application supports TLS 1.2 or later.

**Port:** 5443

### 5.3 SSH

SSH provides a secure communication channel using SSH-2 and the Paramiko library.

Characteristics:
- TCP connection establishment.
- SSH identification exchange.
- Key exchange algorithm negotiation.
- Server host-key verification.
- User authentication using a password.
- Encrypted communication through an SSH session.

The server host-key fingerprint is verified before user authentication.

**Port:** 2222

## 6. Seven-Stage Handshake Visualization

The client application provides an educational visualization of connection establishment for HTTPS and SSH.

The visualization consists of seven stages.

### Common TCP Handshake

The first three stages represent the TCP three-way handshake.

| Stage | Message | Direction | Description |
|---|---|---|---|
| 1 | SYN | Client → Server | Requests a TCP connection |
| 2 | SYN-ACK | Server → Client | Accepts the connection request |
| 3 | ACK | Client → Server | Confirms the TCP connection |

### HTTPS Handshake

The four following stages summarize the TLS connection establishment process.

| Stage | Message / Operation | Description |
|---|---|---|
| 4 | TLS ClientHello | Client proposes supported TLS versions and cryptographic suites |
| 5 | TLS ServerHello + Certificate | Server selects connection parameters and presents its certificate |
| 6 | Key Exchange | Negotiation of a shared secret and derivation of session keys |
| 7 | TLS Finished | Confirmation of the secure TLS connection |

### SSH Handshake

The four following stages summarize the SSH-2 connection establishment process.

| Stage | Message / Operation | Description |
|---|---|---|
| 4 | SSH Identification | Client and server exchange their SSH protocol versions |
| 5 | SSH KEXINIT | Both sides negotiate cryptographic and key exchange algorithms |
| 6 | Diffie-Hellman + Signature | Establishment of a shared secret and verification of the server host key |
| 7 | SSH NEWKEYS | Activation of negotiated session keys and establishment of the secure channel |

**Note:** The TCP handshake stages are pedagogical representations in the application log, not actual packet captures. TLS and SSH handshakes are executed by the underlying communication libraries; their stages are presented in a simplified educational form.

HTTP does not perform a TLS or SSH handshake and therefore does not use the seven-stage security handshake visualization.

## 7. Project Structure

The repository contains both client-side and server-side implementations.

```text
crypto-client-server/
│
├── client.py
├── canaux_client.py
├── crypto_utils.py
├── .gitignore
├── README.md
│
└── server/
    ├── server.py
    ├── canaux_serveur.py
    ├── crypto_utils.py
    └── .gitignore
```

### Client-side files

| File | Description |
|---|---|
| `client.py` | Main client application and web interface |
| `canaux_client.py` | Implements HTTP, HTTPS and SSH communication |
| `crypto_utils.py` | Encryption, decryption and integrity verification |
| `.gitignore` | Excludes local and sensitive files |

### Server-side files

| File | Description |
|---|---|
| `server/server.py` | Main server application, message reception and decryption |
| `server/canaux_serveur.py` | Implements HTTP, HTTPS and SSH server channels |
| `server/crypto_utils.py` | Cryptographic operations used by the server |
| `server/.gitignore` | Excludes private keys, certificates and local files |

## 8. Network Configuration

The project is tested using two virtual machines connected through a virtual network.

The following configuration is used in the current test environment:

| Component | Address / Port |
|---|---|
| Client VM | `192.168.199.137` |
| Server VM | `192.168.199.138` |
| Client web interface | `127.0.0.1:5001` |
| Server HTTP interface | `5000` |
| HTTPS communication | `5443` |
| SSH communication | `2222` |

These IP addresses are specific to the current virtual-machine environment and must be adapted when using a different network.

## 9. Installation and Setup

### 9.1 Prerequisites

- Python 3
- Two virtual machines or two separate machines connected through a network
- Git
- Required Python libraries

### 9.2 Clone the Repository

On both machines:

```bash
git clone https://github.com/soulaima7/crypto-client-server.git
cd crypto-client-server
```

### 9.3 Install Dependencies

Create a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install the required libraries:

```bash
pip install Flask pycryptodome cryptography paramiko
```

Perform these steps on both machines.

## 10. Running the Application

### 10.1 Start the Server

On the server VM:

```bash
cd ~/crypto-client-server/server
source ../venv/bin/activate
python3 server.py
```

The server starts the following services:

- HTTP server on port 5000.
- HTTPS server on port 5443.
- SSH server on port 2222.

The server automatically generates its cryptographic keys and the necessary certificates and SSH host key when they do not already exist.

The server terminal displays its IP address, certificate fingerprint, SSH host-key fingerprint and SSH authentication credentials.

### 10.2 Start the Client

On the client VM:

```bash
cd ~/crypto-client-server
source venv/bin/activate
python3 client.py
```

Open the client interface in Firefox:

```text
http://127.0.0.1:5001
```

Enter the server VM's IP address and select the desired communication channel and cryptographic algorithm.

### 10.3 Communication and Decryption

The client can:

1. Select the content type (text, image or video).
2. Select a cryptographic algorithm.
3. Select HTTP, HTTPS or SSH.
4. Test the connection.
5. Observe the connection establishment visualization when using HTTPS or SSH.
6. Encrypt and send the selected content.
7. The server receives and stores the encrypted message.
8. Select a received message and decrypt it.
9. Verify the SHA-256 integrity hash.

## 11. Security Considerations

- Private cryptographic keys must remain on the server.
- Sensitive credentials and private keys must never be committed to the repository.
- HTTPS uses a self-signed certificate for experimental purposes.
- HTTPS certificate fingerprints are checked by the client.
- SSH server host-key fingerprints are verified by the client.
- HTTP does not provide transport-layer encryption or server authentication.
- Application-level encryption provides an additional layer of protection for message content.
- The project is intended for educational and experimental purposes and is not a production-ready security solution.

## 12. Project Objectives

The main objectives of this project are to:

- Understand secure client-server communication.
- Implement symmetric and asymmetric cryptographic algorithms.
- Explore secure key exchange mechanisms.
- Compare HTTP, HTTPS and SSH communication channels.
- Encrypt and decrypt text messages, images and videos.
- Verify data integrity using SHA-256.
- Understand TCP, TLS and SSH connection establishment.
- Visualize the seven stages of HTTPS and SSH connection establishment.
- Experiment with secure communication between two virtual machines.

---

**Project:** Secure Client-Server Communication Using Cryptographic Protocols  
**Language:** Python  
**Architecture:** Client-Server  
**Repository:** `crypto-client-server`
