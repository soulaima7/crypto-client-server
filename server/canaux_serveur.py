"""
canaux_serveur.py — Canaux de communication sécurisés côté SERVEUR : HTTPS et SSH.

Le message est DÉJÀ chiffré par l'application (AES, RSA, ElGamal ou Diffie-Hellman).
HTTPS et SSH ajoutent une deuxième couche : ils chiffrent aussi le TRANSPORT,
et ils authentifient le serveur (certificat pour HTTPS, clé d'hôte pour SSH).

    HTTP  (port 5000) : transport en clair  — seul le contenu est chiffré
    HTTPS (port 5443) : TLS                 — certificat X.509 auto-signé du serveur
    SSH   (port 2222) : protocole SSH-2     — clé d'hôte RSA + mot de passe utilisateur

Au premier lancement, le certificat HTTPS et la clé d'hôte SSH sont créés dans « cles/ ».
"""
import base64
import datetime
import hashlib
import ipaddress
import json
import os
import secrets
import socket
import threading

import paramiko
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

HTTPS_PORT = 5443
SSH_PORT = 2222

# Identifiants SSH demandés au client (à changer si vous voulez).
SSH_UTILISATEUR = os.getenv("SSH_UTILISATEUR", "tpcrypto")
SSH_MOT_DE_PASSE = os.getenv("SSH_MOT_DE_PASSE")


# ---------------------------------------------------------------------------
# HTTPS : certificat X.509 auto-signé
# ---------------------------------------------------------------------------
def creer_certificat_https(key_dir: str, ip: str):
    """Crée (une seule fois) la clé privée et le certificat auto-signé du serveur."""
    cert_file = os.path.join(key_dir, "https_certificat.pem")
    key_file = os.path.join(key_dir, "https_cle_privee.pem")
    if not (os.path.exists(cert_file) and os.path.exists(key_file)):
        print("Création du certificat HTTPS auto-signé…")
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nom = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "Serveur projet crypto"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TP Cryptographie"),
        ])
        ips = {"127.0.0.1"}
        try:
            ipaddress.ip_address(ip)
            ips.add(ip)
        except ValueError:
            pass
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder()
                .subject_name(nom).issuer_name(nom)          # auto-signé : sujet = émetteur
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(maintenant - datetime.timedelta(minutes=5))
                .not_valid_after(maintenant + datetime.timedelta(days=365))
                .add_extension(x509.SubjectAlternativeName(
                    [x509.DNSName("localhost")] +
                    [x509.IPAddress(ipaddress.ip_address(i)) for i in sorted(ips)]),
                    critical=False)
                .sign(key, hashes.SHA256()))
        with open(key_file, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.TraditionalOpenSSL,
                                      serialization.NoEncryption()))
        with open(cert_file, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(cert_file, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return cert_file, key_file, empreinte_certificat(cert.public_bytes(serialization.Encoding.DER))


def empreinte_certificat(der: bytes) -> str:
    """Empreinte SHA-256 d'un certificat, au format AA:BB:CC:…"""
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def demarrer_https(app, cert_file: str, key_file: str):
    """Lance une deuxième copie du serveur web Flask, en HTTPS (TLS), dans un thread."""
    from werkzeug.serving import make_server
    serveur = make_server("0.0.0.0", HTTPS_PORT, app, threaded=True,
                          ssl_context=(cert_file, key_file))
    threading.Thread(target=serveur.serve_forever, daemon=True).start()


# ---------------------------------------------------------------------------
# SSH : clé d'hôte + petit serveur SSH-2 (bibliothèque paramiko)
# Commandes acceptées sur le canal SSH :
#   public_keys  → renvoie les clés publiques (RSA, ElGamal, DH) en JSON
#   receive      → lit le message chiffré envoyé par le client et le range dans la liste
# ---------------------------------------------------------------------------
def charger_cle_hote_ssh(key_dir: str):
    path = os.path.join(key_dir, "ssh_cle_hote_rsa")
    if not os.path.exists(path):
        print("Création de la clé d'hôte SSH (RSA-2048)…")
        paramiko.RSAKey.generate(2048).write_private_key_file(path)
    key = paramiko.RSAKey(filename=path)
    return key, empreinte_ssh(key)


def empreinte_ssh(key) -> str:
    """Empreinte au format OpenSSH : SHA256:xxxx (Base64 sans « = »)."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


class _Session(paramiko.ServerInterface):
    def __init__(self):
        self.commande = None
        self.pret = threading.Event()

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        ok = (secrets.compare_digest(username, SSH_UTILISATEUR) and
              secrets.compare_digest(password, SSH_MOT_DE_PASSE))
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else \
            paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        self.commande = command.decode("utf-8", "replace").strip()
        self.pret.set()
        return True


class TransportTrace(paramiko.Transport):
    """Transport paramiko qui retient l'algorithme d'échange de clé négocié."""
    kex_negocie = "?"

    def _parse_kex_init(self, m):
        super()._parse_kex_init(m)
        if self.kex_engine is not None:
            self.kex_negocie = getattr(self.kex_engine, "name", type(self.kex_engine).__name__)


def details_ssh(t) -> str:
    return (f"échange de clé {t.kex_negocie}, chiffrement {t.remote_cipher}, "
            f"intégrité {t.remote_mac}, clé d'hôte {t.host_key_type}")


def _lire_jusqu_a_eof(chan, limite=160 * 1024 * 1024) -> bytes:
    data = bytearray()
    while True:
        bloc = chan.recv(1024 * 1024)
        if not bloc:
            return bytes(data)
        data += bloc
        if len(data) > limite:
            raise ValueError("Message trop volumineux.")


def _gerer_client_ssh(sock, adresse, host_key, public_keys, on_message):
    t = TransportTrace(sock)
    try:
        t.add_server_key(host_key)
        session = _Session()
        t.start_server(server=session)
        chan = t.accept(30)                       # attend l'authentification + le canal
        if chan is None:
            return
        if not session.pret.wait(10):
            chan.close()
            return
        try:
            if session.commande == "public_keys":
                reponse = public_keys()
            elif session.commande == "receive":
                token = _lire_jusqu_a_eof(chan).decode("ascii", "replace").strip()
                reponse = on_message(token, adresse[0], "SSH", details_ssh(t))
            else:
                reponse = {"ok": False, "error": f"Commande SSH inconnue : {session.commande}"}
        except Exception as e:                                    # noqa: BLE001
            reponse = {"ok": False, "error": str(e)}
        chan.sendall(json.dumps(reponse).encode("utf-8"))
        chan.send_exit_status(0 if reponse.get("ok", True) else 1)
        chan.close()
    except Exception as e:                                        # noqa: BLE001
        print(f"[SSH] Connexion de {adresse[0]} interrompue : {e}")
    finally:
        t.close()


def demarrer_ssh(host_key, public_keys, on_message):
    """Écoute sur le port SSH et traite chaque client dans un thread."""
    ecoute = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ecoute.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ecoute.bind(("0.0.0.0", SSH_PORT))
    ecoute.listen(20)

    def boucle():
        while True:
            sock, adresse = ecoute.accept()
            threading.Thread(target=_gerer_client_ssh, daemon=True,
                             args=(sock, adresse, host_key, public_keys, on_message)).start()

    threading.Thread(target=boucle, daemon=True).start()
