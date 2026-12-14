"""
crypto_utils.py — Fonctions de chiffrement partagées :
AES, RSA, ElGamal et Diffie-Hellman, avec empreinte SHA-256,
pour trois types de contenu : TEXTE, IMAGE et VIDÉO.

Ce fichier est IDENTIQUE sur la VM client et sur la VM serveur.

Format d'un message chiffré : un texte Base64 qui contient un objet JSON,
par exemple {"algo": "AES", "contenu": "IMAGE", "salt": ..., "nonce": ..., "tag": ..., "ct": ...}.
Les champs "algo" et "contenu" permettent au serveur de savoir quel algorithme
et quel type de contenu ont été utilisés. Le nom du fichier, son type MIME,
les données et l'empreinte SHA-256 sont, eux, À L'INTÉRIEUR de la partie chiffrée.

Mode de chiffrement selon le contenu :
- TEXTE         : RSA et ElGamal chiffrent directement le message, bloc par bloc.
- IMAGE / VIDÉO : chiffrement HYBRIDE pour RSA et ElGamal — l'algorithme asymétrique
                  chiffre une clé AES-256 aléatoire, puis AES-GCM chiffre le fichier
                  (chiffrer des Mo bloc par bloc en RSA/ElGamal serait beaucoup trop lent).
- AES et Diffie-Hellman (+ AES-GCM) chiffrent tous les contenus de la même façon.
"""
import base64
import json
import secrets

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF, PBKDF2
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

ALGOS = ("AES", "RSA", "ELGAMAL", "DIFFIE_HELLMAN")
CONTENUS = ("TEXTE", "IMAGE", "VIDEO")
NOMS_ALGOS = {"AES": "AES", "RSA": "RSA", "ELGAMAL": "ElGamal",
              "DIFFIE_HELLMAN": "Diffie-Hellman"}
NOMS_CONTENUS = {"TEXTE": "Texte", "IMAGE": "Image", "VIDEO": "Vidéo"}


# ---------------------------------------------------------------------------
# Outils d'encodage
# ---------------------------------------------------------------------------
def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text)


def pack(algo: str, contenu: str, fields: dict) -> str:
    """Emballe le résultat du chiffrement dans un texte Base64 facile à copier/envoyer."""
    return _b64e(json.dumps({"algo": algo, "contenu": contenu, **fields}).encode("utf-8"))


def unpack(token: str) -> dict:
    """Déballe un message chiffré. Lève ValueError si le texte n'est pas valide."""
    try:
        data = json.loads(_b64d(token.strip()))
    except Exception:
        raise ValueError("Le texte saisi n'est pas un message chiffré valide.")
    if not isinstance(data, dict) or data.get("algo") not in ALGOS:
        raise ValueError("Algorithme inconnu dans le message chiffré.")
    data.setdefault("contenu", "TEXTE")          # anciens messages = texte
    return data


def detect_algo(token: str) -> str:
    return unpack(token)["algo"]


def detect_contenu(token: str) -> str:
    return unpack(token)["contenu"]


# ---------------------------------------------------------------------------
# AES-256-GCM : brique commune (utilisée par AES, Diffie-Hellman et le mode hybride)
# GCM chiffre ET authentifie : toute modification du message est détectée.
# ---------------------------------------------------------------------------
def _gcm_encrypt(key: bytes, data: bytes) -> dict:
    cipher = AES.new(key, AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(data)
    return {"nonce": _b64e(cipher.nonce), "tag": _b64e(tag), "ct": _b64e(ct)}


def _gcm_decrypt(key: bytes, fields: dict) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM, nonce=_b64d(fields["nonce"]))
    return cipher.decrypt_and_verify(_b64d(fields["ct"]), _b64d(fields["tag"]))


# ---------------------------------------------------------------------------
# AES (symétrique) — même mot de passe des deux côtés
# La clé AES-256 est dérivée du mot de passe avec PBKDF2-SHA256.
# ---------------------------------------------------------------------------
PBKDF2_ITERATIONS = 200_000


def _aes_key(password: str, salt: bytes) -> bytes:
    return PBKDF2(password, salt, dkLen=32, count=PBKDF2_ITERATIONS,
                  hmac_hash_module=SHA256)


def aes_encrypt(data: bytes, password: str) -> dict:
    if not password:
        raise ValueError("Un mot de passe est nécessaire pour AES.")
    salt = get_random_bytes(16)
    return {"salt": _b64e(salt), **_gcm_encrypt(_aes_key(password, salt), data)}


def aes_decrypt(fields: dict, password: str) -> bytes:
    if not password:
        raise ValueError("Un mot de passe est nécessaire pour AES.")
    try:
        return _gcm_decrypt(_aes_key(password, _b64d(fields["salt"])), fields)
    except (KeyError, ValueError):
        raise ValueError("Mot de passe incorrect (ou message modifié).")


# ---------------------------------------------------------------------------
# RSA (asymétrique) — le client chiffre avec la clé PUBLIQUE du serveur,
# seul le serveur peut déchiffrer avec sa clé PRIVÉE.
# RSA-2048 avec remplissage OAEP (SHA-256), blocs de 190 octets maximum.
# ---------------------------------------------------------------------------
def rsa_generate(bits: int = 2048):
    return RSA.generate(bits)


def _rsa_blocks_encrypt(data: bytes, public_pem: str) -> list:
    key = RSA.import_key(public_pem)
    cipher = PKCS1_OAEP.new(key, hashAlgo=SHA256)
    step = key.size_in_bytes() - 2 * SHA256.digest_size - 2   # 190 octets par bloc
    return [_b64e(cipher.encrypt(data[i:i + step]))
            for i in range(0, max(len(data), 1), step)]


def _rsa_blocks_decrypt(blocks: list, private_key) -> bytes:
    cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
    return b"".join(cipher.decrypt(_b64d(b)) for b in blocks)


def rsa_encrypt(data: bytes, public_pem: str, hybride: bool) -> dict:
    if not hybride:
        return {"mode": "direct", "blocks": _rsa_blocks_encrypt(data, public_pem)}
    session_key = get_random_bytes(32)              # clé AES aléatoire
    return {"mode": "hybride",
            "cle_chiffree": _rsa_blocks_encrypt(session_key, public_pem),
            **_gcm_encrypt(session_key, data)}


def rsa_decrypt(fields: dict, private_key) -> bytes:
    try:
        if fields.get("mode") == "hybride":
            session_key = _rsa_blocks_decrypt(fields["cle_chiffree"], private_key)
            return _gcm_decrypt(session_key, fields)
        return _rsa_blocks_decrypt(fields["blocks"], private_key)
    except (KeyError, ValueError, TypeError):
        raise ValueError("Impossible de déchiffrer : ce message n'a pas été chiffré "
                         "avec la clé publique RSA de ce serveur (ou il a été modifié).")


# ---------------------------------------------------------------------------
# ElGamal (asymétrique) — version « manuelle » (pycryptodome ne fournit pas
# le chiffrement ElGamal). Groupe : nombre premier 2048 bits de la RFC 3526
# (groupe MODP n°14), générateur g = 2.
#   Clé privée : x        Clé publique : y = g^x mod p
#   Chiffrement : k aléatoire, c1 = g^k mod p, c2 = m * y^k mod p
#   Déchiffrement : m = c2 * (c1^x)^-1 mod p
# Version « manuel scolaire » pour un projet de cours.
# ---------------------------------------------------------------------------
ELGAMAL_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
ELGAMAL_G = 2
ELGAMAL_BLOCK = 200   # octets de message par bloc (< 256 octets du module)


def elgamal_generate() -> dict:
    p, g = ELGAMAL_P, ELGAMAL_G
    x = secrets.randbelow(p - 3) + 2          # clé privée
    return {"p": p, "g": g, "x": x, "y": pow(g, x, p)}


def elgamal_public(keys: dict) -> dict:
    """Partie publique (sans x), en texte pour l'envoyer en JSON."""
    return {"p": str(keys["p"]), "g": str(keys["g"]), "y": str(keys["y"])}


def _elgamal_blocks_encrypt(data: bytes, public: dict) -> list:
    p, g, y = int(public["p"]), int(public["g"]), int(public["y"])
    blocks = []
    for i in range(0, max(len(data), 1), ELGAMAL_BLOCK):
        # octet 0x01 en tête pour ne pas perdre les zéros de début
        m = int.from_bytes(b"\x01" + data[i:i + ELGAMAL_BLOCK], "big")
        k = secrets.randbelow(p - 3) + 2       # nombre aléatoire éphémère
        c1 = pow(g, k, p)
        c2 = (m * pow(y, k, p)) % p
        blocks.append([format(c1, "x"), format(c2, "x")])
    return blocks


def _elgamal_blocks_decrypt(blocks: list, keys: dict) -> bytes:
    p, x = keys["p"], keys["x"]
    out = b""
    for c1_hex, c2_hex in blocks:
        c1, c2 = int(c1_hex, 16), int(c2_hex, 16)
        s = pow(c1, x, p)                     # secret partagé
        m = (c2 * pow(s, -1, p)) % p          # m = c2 / s
        raw = m.to_bytes((m.bit_length() + 7) // 8, "big")
        if not raw or raw[0] != 1:
            raise ValueError
        out += raw[1:]
    return out


def elgamal_encrypt(data: bytes, public: dict, hybride: bool) -> dict:
    if not hybride:
        return {"mode": "direct", "blocks": _elgamal_blocks_encrypt(data, public)}
    session_key = get_random_bytes(32)
    return {"mode": "hybride",
            "cle_chiffree": _elgamal_blocks_encrypt(session_key, public),
            **_gcm_encrypt(session_key, data)}


def elgamal_decrypt(fields: dict, keys: dict) -> bytes:
    try:
        if fields.get("mode") == "hybride":
            session_key = _elgamal_blocks_decrypt(fields["cle_chiffree"], keys)
            return _gcm_decrypt(session_key, fields)
        return _elgamal_blocks_decrypt(fields["blocks"], keys)
    except (KeyError, ValueError, TypeError):
        raise ValueError("Impossible de déchiffrer : ce message n'a pas été chiffré "
                         "avec la clé publique ElGamal de ce serveur (ou il a été modifié).")


# ---------------------------------------------------------------------------
# Diffie-Hellman (échange de clé) + AES-256-GCM
# DH calcule un secret partagé ; AES-GCM chiffre/authentifie ensuite le contenu.
# Groupe MODP 2048 bits (RFC 3526), g = 2.
# ---------------------------------------------------------------------------
DH_P = ELGAMAL_P
DH_G = 2
DH_CONTEXT = b"projet-crypto-dh-aes-gcm"


def dh_generate_private() -> int:
    return secrets.randbelow(DH_P - 3) + 2


def dh_public(private: int) -> int:
    return pow(DH_G, private, DH_P)


def _dh_key(shared: int, salt: bytes) -> bytes:
    return HKDF(shared.to_bytes((DH_P.bit_length() + 7) // 8, "big"),
                32, salt, SHA256, context=DH_CONTEXT)


def dh_encrypt(data: bytes, server_public: str) -> dict:
    server_y = int(server_public)
    if not 2 <= server_y <= DH_P - 2:
        raise ValueError("Clé publique Diffie-Hellman du serveur invalide.")
    client_private = dh_generate_private()
    shared = pow(server_y, client_private, DH_P)
    salt = get_random_bytes(16)
    return {"client_public": str(dh_public(client_private)), "salt": _b64e(salt),
            **_gcm_encrypt(_dh_key(shared, salt), data)}


def dh_decrypt(fields: dict, server_private: int) -> bytes:
    try:
        client_y = int(fields["client_public"])
        if not 2 <= client_y <= DH_P - 2:
            raise ValueError
        shared = pow(client_y, server_private, DH_P)
        return _gcm_decrypt(_dh_key(shared, _b64d(fields["salt"])), fields)
    except (KeyError, TypeError, ValueError):
        raise ValueError("Échec Diffie-Hellman : clé invalide ou message modifié.")


# ---------------------------------------------------------------------------
# Enveloppe protégée : contenu + nom + type MIME + empreinte SHA-256.
# Toute l'enveloppe est chiffrée. SHA-256 est une fonction de hachage à sens unique
# (ce n'est pas un chiffrement) : le serveur recalcule l'empreinte après
# déchiffrement et la compare à celle envoyée par le client.
# ---------------------------------------------------------------------------
def _make_envelope(contenu: str, data: bytes, nom: str, mime: str) -> bytes:
    envelope = {
        "__crypto_project_payload__": 2,
        "contenu": contenu,
        "nom": nom,
        "mime": mime,
        "sha256": SHA256.new(data).hexdigest(),
        "data": _b64e(data),
    }
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _open_envelope(raw: bytes, contenu: str) -> dict:
    try:
        env = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        env = None
    if not isinstance(env, dict) or env.get("__crypto_project_payload__") not in (1, 2):
        # Très ancien message : texte brut sans empreinte.
        return {"contenu": "TEXTE", "data": raw, "nom": "", "mime": "text/plain",
                "sha256": None}
    if env["__crypto_project_payload__"] == 1:      # format de la version précédente
        data, contenu, nom, mime = env.get("message", "").encode("utf-8"), "TEXTE", "", "text/plain"
    else:
        data = _b64d(env.get("data", ""))
        contenu, nom, mime = env.get("contenu", contenu), env.get("nom", ""), env.get("mime", "")
    received = str(env.get("sha256", "")).lower()
    calculated = SHA256.new(data).hexdigest()
    if not secrets.compare_digest(calculated, received):
        raise ValueError("Échec de vérification SHA-256 : le contenu a été modifié.")
    return {"contenu": contenu, "data": data, "nom": nom, "mime": mime,
            "sha256": calculated}


# ---------------------------------------------------------------------------
# Fonctions générales utilisées par client.py et server.py
# ---------------------------------------------------------------------------
def encrypt(algo: str, data, contenu: str = "TEXTE", nom: str = "", mime: str = "",
            password: str = "", public_keys: dict = None) -> str:
    """Chiffre un texte (str) ou un fichier (bytes) et renvoie le message chiffré."""
    algo, contenu = algo.upper(), contenu.upper()
    if contenu not in CONTENUS:
        raise ValueError(f"Type de contenu inconnu : {contenu}")
    if isinstance(data, str):
        data = data.encode("utf-8")
        mime = mime or "text/plain"
    plain = _make_envelope(contenu, data, nom, mime)
    hybride = contenu != "TEXTE"
    if algo == "AES":
        fields = aes_encrypt(plain, password)
    elif algo == "RSA":
        fields = rsa_encrypt(plain, public_keys["rsa"], hybride)
    elif algo == "ELGAMAL":
        fields = elgamal_encrypt(plain, public_keys["elgamal"], hybride)
    elif algo in ("DIFFIE_HELLMAN", "DIFFIE-HELLMAN", "DH"):
        algo = "DIFFIE_HELLMAN"
        fields = dh_encrypt(plain, public_keys["diffie_hellman"])
    else:
        raise ValueError(f"Algorithme inconnu : {algo}")
    return pack(algo, contenu, fields)


def decrypt_content(token: str, password: str = "", rsa_key=None,
                    elgamal_keys=None, dh_private=None) -> dict:
    """Déchiffre et vérifie SHA-256.
    Renvoie {"algo", "contenu", "data" (bytes), "nom", "mime", "sha256"}."""
    d = unpack(token)
    algo = d["algo"]
    if algo == "AES":
        raw = aes_decrypt(d, password)
    elif algo == "RSA":
        raw = rsa_decrypt(d, rsa_key)
    elif algo == "ELGAMAL":
        raw = elgamal_decrypt(d, elgamal_keys)
    else:
        raw = dh_decrypt(d, dh_private)
    result = _open_envelope(raw, d["contenu"])
    result["algo"] = algo
    return result


def decrypt(token: str, password: str = "", rsa_key=None, elgamal_keys=None,
            dh_private=None) -> str:
    """Raccourci pour un message TEXTE : renvoie directement le texte."""
    r = decrypt_content(token, password, rsa_key, elgamal_keys, dh_private)
    return r["data"].decode("utf-8")
