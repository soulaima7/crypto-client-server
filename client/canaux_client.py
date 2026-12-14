"""
canaux_client.py — Canaux de communication côté CLIENT : HTTP, HTTPS et SSH.

Chaque appel renvoie la réponse du serveur ET un « journal » : la liste des étapes
de la connexion (poignée de main TLS, échange de clé SSH, vérification d'identité…),
affichée dans l'interface pour comprendre ce qui se passe.

Vérification de l'identité du serveur (« TOFU » : Trust On First Use) :
le certificat HTTPS est auto-signé (pas d'autorité de certification) et SSH n'en utilise pas.
À la première connexion, le client enregistre l'empreinte du serveur dans
« empreintes_connues.json » (comme ~/.ssh/known_hosts). Aux connexions suivantes,
si l'empreinte change, la connexion est REFUSÉE : possible attaque de l'homme du milieu.
"""
import http.client
import json
import os
import socket
import ssl
import urllib.error
import urllib.request

import paramiko
from cryptography import x509

PORTS = {"HTTP": 5000, "HTTPS": 5443, "SSH": 2222}
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FICHIER_EMPREINTES = os.path.join(BASE_DIR, "empreintes_connues.json")


class ErreurCanal(Exception):
    """Erreur de connexion à afficher à l'utilisateur (avec le journal déjà rempli)."""


# ---------------------------------------------------------------------------
# Empreintes connues (TOFU)
# ---------------------------------------------------------------------------
def _charger_empreintes() -> dict:
    try:
        with open(FICHIER_EMPREINTES) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def verifier_empreinte(canal: str, hote: str, empreinte: str, journal: list):
    connues = _charger_empreintes()
    cle = f"{canal} {hote}"
    if cle not in connues:
        connues[cle] = empreinte
        with open(FICHIER_EMPREINTES, "w") as f:
            json.dump(connues, f, indent=2)
        journal.append("⚠ Première connexion à ce serveur : empreinte ENREGISTRÉE. "
                       "Comparez-la avec celle affichée sur la page du serveur.")
    elif connues[cle] == empreinte:
        journal.append("✔ Empreinte identique à celle enregistrée : c'est bien le même serveur.")
    else:
        journal.append("✘ L'EMPREINTE A CHANGÉ ! Connexion refusée.")
        raise ErreurCanal(
            "ALERTE SÉCURITÉ : l'identité du serveur a changé (empreinte différente). "
            "Il peut s'agir d'une attaque de l'homme du milieu. Si vous avez vous-même "
            "recréé les clés du serveur, cliquez sur « Oublier les empreintes ».")


def oublier_empreintes():
    if os.path.exists(FICHIER_EMPREINTES):
        os.remove(FICHIER_EMPREINTES)


def nom_hote(adresse: str) -> str:
    """« 192.168.1.5 », « http://192.168.1.5:5000/ » → « 192.168.1.5 »."""
    adresse = adresse.strip()
    for prefixe in ("http://", "https://", "ssh://"):
        if adresse.startswith(prefixe):
            adresse = adresse[len(prefixe):]
    adresse = adresse.split("/")[0].split(":")[0]
    if not adresse:
        raise ErreurCanal("Saisissez l'adresse IP du serveur.")
    return adresse


def taille(n: int) -> str:
    return f"{n / 1024:.1f} Ko" if n < 1024 * 1024 else f"{n / 1024 / 1024:.1f} Mo"
def afficher_handshake_tcp(journal, hote, port):
    """Représentation pédagogique du handshake TCP (non capturée sur le réseau)."""
    journal.append(
        f"— Étape 1 : TCP SYN — Client → Serveur ({hote}:{port}) — "
        "demande d'ouverture de connexion."
    )
    journal.append(
        f"— Étape 2 : TCP SYN-ACK — Serveur → Client ({hote}) — "
        "acceptation de la connexion."
    )
    journal.append(
        f"— Étape 3 : TCP ACK — Client → Serveur ({hote}) — "
        "confirmation de l'établissement de la connexion TCP."
    )

# ---------------------------------------------------------------------------
# HTTP (en clair)
# ---------------------------------------------------------------------------
def _http(hote, commande, token, journal, timeout):
    url = f"http://{hote}:{PORTS['HTTP']}"
    journal.append(f"Connexion TCP à {hote}:{PORTS['HTTP']} (HTTP).")
    journal.append("Aucune poignée de main de sécurité : le transport n'est PAS chiffré "
                   "et l'identité du serveur n'est PAS vérifiée.")
    if commande == "public_keys":
        req = urllib.request.Request(url + "/api/public_keys")
        journal.append("Requête GET /api/public_keys (en clair).")
    else:
        corps = json.dumps({"token": token}).encode()
        req = urllib.request.Request(url + "/api/receive", data=corps,
                                     headers={"Content-Type": "application/json"})
        journal.append(f"Requête POST /api/receive en clair ({taille(len(corps))}) — "
                       "un espion voit le message chiffré, mais pas son contenu.")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read() or b'{"ok": false, "error": "Erreur du serveur"}')


# ---------------------------------------------------------------------------
# HTTPS (TLS)
# ---------------------------------------------------------------------------
def _https(hote, commande, token, journal, timeout):
    port = PORTS["HTTPS"]

    # Certificat auto-signé : vérification de son empreinte après la poignée de main.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    conn = http.client.HTTPSConnection(
        hote, port, timeout=timeout, context=ctx
    )

    # Handshake TCP : 3 étapes pédagogiques
    afficher_handshake_tcp(journal, hote, port)

    # Connexion TCP réelle + handshake TLS réel
    conn.connect()

    # Handshake TLS : 4 étapes pédagogiques
    journal.append(
        "— Étape 4 : TLS ClientHello — Client → Serveur — "
        "proposition des versions TLS et des suites cryptographiques."
    )
    journal.append(
        "— Étape 5 : TLS ServerHello + Certificate — Serveur → Client — "
        "sélection des paramètres TLS et présentation du certificat."
    )
    journal.append(
        "— Étape 6 : Échange de clés — négociation du secret partagé "
        "(ECDHE/DHE selon la négociation) et dérivation des clés de session."
    )
    journal.append(
        "— Étape 7 : TLS Finished — confirmation de l'établissement "
        "du canal sécurisé."
    )

    sock = conn.sock
    version, (suite, _, bits) = sock.version(), sock.cipher()
    journal.append(f"Protocole négocié : {version} — suite de chiffrement {suite} ({bits} bits).")
    if version == "TLSv1.3":
        journal.append("Échange de clé éphémère (EC)DHE : une nouvelle clé de session à chaque "
                       "connexion (confidentialité persistante).")
    der = sock.getpeercert(binary_form=True)
    cert = x509.load_der_x509_certificate(der)
    cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    fin = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    journal.append(f"Certificat reçu : « {cn[0].value if cn else '?'} », auto-signé, "
                   f"valide jusqu'au {fin:%d/%m/%Y}.")
    from hashlib import sha256
    h = sha256(der).hexdigest().upper()
    empreinte = ":".join(h[i:i + 2] for i in range(0, len(h), 2))
    journal.append(f"Empreinte SHA-256 du certificat : {empreinte}")
    try:
        verifier_empreinte("HTTPS", f"{hote}:{port}", empreinte, journal)
    except ErreurCanal:
        conn.close()
        raise
    journal.append("Canal TLS établi : tout ce qui suit est chiffré et authentifié.")
    if commande == "public_keys":
        conn.request("GET", "/api/public_keys")
        journal.append("Requête GET /api/public_keys dans le tunnel TLS.")
    else:
        corps = json.dumps({"token": token}).encode()
        conn.request("POST", "/api/receive", body=corps,
                     headers={"Content-Type": "application/json"})
        journal.append(f"Requête POST /api/receive dans le tunnel TLS ({taille(len(corps))}) — "
                       "double protection : contenu chiffré + transport chiffré.")
    reponse = conn.getresponse()
    data = json.loads(reponse.read())
    conn.close()
    return data


# ---------------------------------------------------------------------------
# SSH (SSH-2, bibliothèque paramiko)
# ---------------------------------------------------------------------------
class _TransportTrace(paramiko.Transport):
    """Transport paramiko qui retient l'algorithme d'échange de clé négocié."""
    kex_negocie = "?"

    def _parse_kex_init(self, m):
        super()._parse_kex_init(m)
        if self.kex_engine is not None:
            self.kex_negocie = getattr(self.kex_engine, "name", type(self.kex_engine).__name__)


def _ssh(hote, commande, token, journal, timeout, utilisateur, mot_de_passe):
    import base64
    import hashlib
    port = PORTS["SSH"]
    # Handshake TCP : 3 étapes
    afficher_handshake_tcp(journal, hote, port)
    
    # Connexion TCP réelle
    sock = socket.create_connection((hote, port), timeout=timeout)
    t = _TransportTrace(sock)
    
    try:
        # Handshake SSH réel
        t.start_client(timeout=timeout)
    
        # Handshake SSH : 4 étapes pédagogiques
        journal.append(
            "— Étape 4 : SSH Identification — "
            "Client ↔ Serveur — échange des versions SSH-2."
        )
    
        journal.append(
            "— Étape 5 : SSH KEXINIT — "
            "Client ↔ Serveur — négociation des algorithmes "
            "de chiffrement et d'échange de clés."
        )
    
        journal.append(
            "— Étape 6 : Diffie-Hellman + signature — "
            "échange du secret partagé et vérification "
            "de la clé d'hôte du serveur."
        )
    
        journal.append(
            "— Étape 7 : SSH NEWKEYS — "
            "activation des clés de session et établissement "
            "du canal SSH sécurisé."
        )
        journal.append(f"Échange des versions : le serveur annonce « {t.remote_version} ».")
        kex = t.kex_negocie
        if "mlkem" in kex:
            explication = "hybride : Diffie-Hellman sur courbe elliptique X25519 + ML-KEM post-quantique"
        elif "curve25519" in kex or "ecdh" in kex:
            explication = "Diffie-Hellman sur courbe elliptique"
        elif "diffie-hellman" in kex:
            explication = "Diffie-Hellman classique"
        else:
            explication = "échange de clé"
        journal.append(f"Échange de clé : {kex} ({explication}) → les deux côtés calculent "
                       "les mêmes clés de session, qui ne circulent jamais sur le réseau.")
        cle_hote = t.get_remote_server_key()
        empreinte = "SHA256:" + base64.b64encode(
            hashlib.sha256(cle_hote.asbytes()).digest()).decode().rstrip("=")
        journal.append(f"Clé d'hôte du serveur ({cle_hote.get_name()}) — empreinte {empreinte}")
        journal.append("Le serveur a signé l'échange de clé avec sa clé d'hôte : "
                       "il prouve qu'il possède la clé privée correspondante.")
        verifier_empreinte("SSH", f"{hote}:{port}", empreinte, journal)
        journal.append(f"Chiffrement négocié : {t.local_cipher}, intégrité {t.local_mac}.")
        try:
            t.auth_password(utilisateur, mot_de_passe)
        except paramiko.AuthenticationException:
            journal.append(f"✘ Authentification de « {utilisateur} » refusée.")
            raise ErreurCanal("Identifiants SSH refusés : vérifiez l'utilisateur et le mot de "
                              "passe SSH affichés sur la page du serveur.")
        journal.append(f"Authentification de l'utilisateur « {utilisateur} » par mot de passe "
                       "(envoyé DANS le tunnel chiffré) : réussie.")
        chan = t.open_session(timeout=timeout)
        chan.settimeout(timeout)
        chan.exec_command(commande)
        if commande == "receive":
            chan.sendall(token.encode("ascii"))
            journal.append(f"Canal de session ouvert, commande « receive » : envoi du message "
                           f"chiffré dans le tunnel SSH ({taille(len(token))}).")
        else:
            journal.append("Canal de session ouvert, commande « public_keys ».")
        chan.shutdown_write()
        data = bytearray()
        while True:
            bloc = chan.recv(1024 * 1024)
            if not bloc:
                break
            data += bloc
        return json.loads(bytes(data))
    except paramiko.SSHException as e:
        raise ErreurCanal(f"Erreur SSH : {e}")
    finally:
        t.close()


# ---------------------------------------------------------------------------
# Point d'entrée unique
# ---------------------------------------------------------------------------
def appeler(canal: str, adresse: str, commande: str, token: str = "", journal: list = None,
            ssh_utilisateur: str = "", ssh_mot_de_passe: str = "", timeout: int = 15) -> dict:
    """commande = "public_keys" (récupérer les clés publiques) ou "receive" (envoyer un message)."""
    journal = journal if journal is not None else []
    hote = nom_hote(adresse)
    canal = canal.upper()
    try:
        if canal == "HTTP":
            return _http(hote, commande, token, journal, timeout)
        if canal == "HTTPS":
            return _https(hote, commande, token, journal, timeout)
        if canal == "SSH":
            return _ssh(hote, commande, token, journal, timeout, ssh_utilisateur, ssh_mot_de_passe)
        raise ErreurCanal(f"Canal inconnu : {canal}")
    except ErreurCanal:
        raise
    except ssl.SSLError as e:
        journal.append(f"✘ Échec de la poignée de main TLS : {e}")
        raise ErreurCanal("Échec de la connexion HTTPS (TLS). Le serveur est-il bien la "
                          "nouvelle version de server.py ?")
    except (OSError, urllib.error.URLError) as e:
        journal.append(f"✘ Connexion impossible : {e}")
        raise ErreurCanal(f"Serveur injoignable sur le port {PORTS.get(canal, '?')} ({canal}). "
                          "Vérifiez l'adresse IP et que server.py est bien lancé sur l'autre VM.")
