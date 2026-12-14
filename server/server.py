"""
server.py — VM SERVEUR : reçoit les messages chiffrés et les déchiffre.

Lancer :   python3 server.py
Ouvrir :   http://localhost:5000   (dans Firefox, sur la VM serveur)

Contenus acceptés : Texte, Image et Vidéo, avec AES, RSA, ElGamal ou Diffie-Hellman.

Canaux de réception (voir canaux_serveur.py) :
    HTTP  port 5000  — page web + API, transport en clair
    HTTPS port 5443  — même API, protégée par TLS (certificat auto-signé)
    SSH   port 2222  — protocole SSH-2 (clé d'hôte + mot de passe)

Au premier lancement, le serveur crée ses clés RSA, ElGamal et Diffie-Hellman
dans le dossier « cles/ ».
Le client récupère automatiquement les clés PUBLIQUES ; les clés PRIVÉES ne quittent jamais
cette VM.
"""
import base64
import json
import os
import socket
import threading
from datetime import datetime

from Crypto.PublicKey import RSA
from flask import Flask, jsonify, render_template_string, request

import canaux_serveur as cs
import crypto_utils as cu

PORT = 5000
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEY_DIR = os.path.join(BASE_DIR, "cles")
RSA_FILE = os.path.join(KEY_DIR, "rsa_privee.pem")
ELG_FILE = os.path.join(KEY_DIR, "elgamal_privee.json")
DH_FILE = os.path.join(KEY_DIR, "diffie_hellman_privee.json")


def load_or_create_keys():
    os.makedirs(KEY_DIR, exist_ok=True)
    if os.path.exists(RSA_FILE):
        with open(RSA_FILE, "rb") as f:
            rsa_key = RSA.import_key(f.read())
    else:
        print("Création de la paire de clés RSA-2048…")
        rsa_key = cu.rsa_generate()
        with open(RSA_FILE, "wb") as f:
            f.write(rsa_key.export_key())
    if os.path.exists(ELG_FILE):
        with open(ELG_FILE) as f:
            elg = {k: int(v) for k, v in json.load(f).items()}
    else:
        print("Création de la paire de clés ElGamal…")
        elg = cu.elgamal_generate()
        with open(ELG_FILE, "w") as f:
            json.dump({k: str(v) for k, v in elg.items()}, f)
    if os.path.exists(DH_FILE):
        with open(DH_FILE) as f:
            dh_private = int(json.load(f)["private"])
    else:
        print("Création de la clé privée Diffie-Hellman…")
        dh_private = cu.dh_generate_private()
        with open(DH_FILE, "w") as f:
            json.dump({"private": str(dh_private)}, f)
    return rsa_key, elg, dh_private


def local_ip():
    """Adresse IP de cette VM sur le réseau (celle à donner au client)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "inconnue (tapez « hostname -I » dans un terminal)"


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 150 * 1024 * 1024     # messages chiffrés jusqu'à 150 Mo
RSA_KEY, ELG_KEYS, DH_PRIVATE = load_or_create_keys()
IP = local_ip()
HTTPS_CERT, HTTPS_KEY, HTTPS_EMPREINTE = cs.creer_certificat_https(KEY_DIR, IP)
SSH_HOST_KEY, SSH_EMPREINTE = cs.charger_cle_hote_ssh(KEY_DIR)
MESSAGES = []
LOCK = threading.Lock()


def taille_lisible(n: int) -> str:
    for unite in ("octets", "Ko", "Mo"):
        if n < 1024 or unite == "Mo":
            return f"{n:.0f} {unite}" if unite == "octets" else f"{n:.1f} {unite}"
        n /= 1024


# ---------------------------------------------------------------------------
# API utilisée par le client
# ---------------------------------------------------------------------------
def cles_publiques() -> dict:
    return {
        "ok": True,
        "rsa": RSA_KEY.publickey().export_key().decode(),
        "elgamal": cu.elgamal_public(ELG_KEYS),
        "diffie_hellman": str(cu.dh_public(DH_PRIVATE)),
    }


def ajouter_message(token: str, expediteur: str, canal: str, details: str = "") -> dict:
    """Range un message chiffré reçu (par HTTP, HTTPS ou SSH) dans la liste."""
    token = (token or "").strip()
    try:
        info = cu.unpack(token)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    with LOCK:
        msg = {
            "id": len(MESSAGES) + 1,
            "time": datetime.now().strftime("%H:%M:%S"),
            "algo": info["algo"],
            "contenu": info["contenu"],
            "canal": canal,
            "details": details,
            "sender": expediteur,
            "taille": taille_lisible(len(token)),
            "token": token,
        }
        MESSAGES.append(msg)
    print(f"[{msg['time']}] Message n°{msg['id']} reçu de {expediteur} par {canal} "
          f"({info['algo']}, {info['contenu']}, {msg['taille']})")
    return {"ok": True, "id": msg["id"]}


@app.get("/api/public_keys")
def public_keys():
    return jsonify(cles_publiques())


@app.post("/api/receive")
def receive():
    token = (request.get_json(silent=True) or {}).get("token", "")
    if request.is_secure:
        canal, details = "HTTPS", "TLS, certificat auto-signé " + HTTPS_EMPREINTE[:23] + "…"
    else:
        canal, details = "HTTP", "transport en clair (seul le contenu est chiffré)"
    reponse = ajouter_message(token, request.remote_addr, canal, details)
    return jsonify(reponse), (200 if reponse["ok"] else 400)


# ---------------------------------------------------------------------------
# API utilisée par la page du serveur
# ---------------------------------------------------------------------------
@app.get("/api/messages")
def messages():
    # On n'envoie qu'un aperçu : une vidéo chiffrée peut faire plusieurs Mo.
    with LOCK:
        return jsonify([{**{k: v for k, v in m.items() if k != "token"},
                         "apercu": m["token"][:3000]} for m in MESSAGES])


@app.post("/api/decrypt")
def decrypt():
    data = request.get_json(silent=True) or {}
    chosen_algo = (data.get("algo") or "").upper()
    chosen_type = (data.get("contenu") or "").upper()
    try:
        if data.get("id"):
            with LOCK:
                found = [m for m in MESSAGES if m["id"] == int(data["id"])]
            if not found:
                raise ValueError("Message introuvable.")
            token = found[0]["token"]
        else:
            token = data.get("token", "")
        info = cu.unpack(token)
        if chosen_algo and chosen_algo != info["algo"]:
            raise ValueError(f"Ce message a été chiffré avec {cu.NOMS_ALGOS[info['algo']]}, "
                             f"pas avec {cu.NOMS_ALGOS[chosen_algo]}. Choisissez le bon algorithme.")
        if chosen_type and chosen_type != info["contenu"]:
            raise ValueError(f"Ce message contient : {cu.NOMS_CONTENUS[info['contenu']]}, "
                             f"pas : {cu.NOMS_CONTENUS[chosen_type]}. Choisissez le bon type de contenu.")
        r = cu.decrypt_content(token, password=data.get("password", ""), rsa_key=RSA_KEY,
                               elgamal_keys=ELG_KEYS, dh_private=DH_PRIVATE)
        answer = {"ok": True, "algo": r["algo"], "contenu": r["contenu"], "nom": r["nom"],
                  "mime": r["mime"], "taille": taille_lisible(len(r["data"])),
                  "sha256_verified": r["sha256"] is not None, "sha256": r["sha256"]}
        if r["contenu"] == "TEXTE":
            answer["text"] = r["data"].decode("utf-8")
        else:
            answer["data"] = base64.b64encode(r["data"]).decode("ascii")
        return jsonify(answer)
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)})


@app.get("/")
def index():
    return render_template_string(
        PAGE, ip=IP, port=PORT, https_port=cs.HTTPS_PORT, ssh_port=cs.SSH_PORT,
        https_empreinte=HTTPS_EMPREINTE, ssh_empreinte=SSH_EMPREINTE,
        ssh_user=cs.SSH_UTILISATEUR, ssh_pass=cs.SSH_MOT_DE_PASSE)


PAGE = r"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<title>Serveur — Déchiffrement</title>
<style>
 body{font-family:Georgia,"Times New Roman",serif;margin:0;padding:30px 20px;color:#222;background:#fff}
 .panel{max-width:960px;margin:20px auto;border:2px solid #2f55a0;border-radius:8px;background:#eee;padding:34px 24px 22px;position:relative}
 .panel-title{position:absolute;top:-17px;left:14px;background:#2f55a0;color:#fff;font-weight:bold;padding:4px 18px;border-radius:3px;font-size:20px}
 .info{font-size:16px;margin:0 0 22px}
 .info code{background:#fff;border:1px solid #bbb;padding:2px 8px;font-size:16px}
 .box{background:#fff;border:1px solid #c8c8c8;border-radius:5px;padding:14px 20px;margin-bottom:26px}
 .box h3{margin:0 0 10px;font-size:19px}
 label.opt{margin-right:60px;font-size:19px;cursor:pointer}
 input[type=radio]{transform:scale(1.4);margin-right:8px}
 .row{display:flex;align-items:center;gap:14px;font-size:18px}
 input[type=text],input[type=password]{font-size:18px;padding:8px;width:420px;border:1px solid #aaa}
 .linkbtn{background:none;border:none;font-family:inherit;font-size:18px;cursor:pointer}
 textarea{width:100%;height:95px;font-family:"Courier New",monospace;font-size:15px;box-sizing:border-box;padding:8px}
 .result{background:#ecfdec;border:1px solid #0a0;min-height:90px;padding:12px;font-size:18px;white-space:pre-wrap;word-break:break-word}
 .result.empty{color:#8a9a8a}
 .result.error{background:#fdecec;border-color:#c00;color:#900}
 .result img,.result video{max-width:100%;max-height:460px;display:block;margin:4px 0 10px}
 .result a{font-size:16px}
 .actions{overflow:hidden;margin-bottom:22px}
 button.main{font-family:inherit;font-size:19px;font-weight:bold;padding:10px 22px;background:#e6e6e6;border:1px solid #aaa;cursor:pointer;float:right}
 button.main:hover{background:#dcdcdc}
 .status{border:1px solid #aaa;background:#fff;padding:8px 14px;font-size:17px;width:65%;word-break:break-all}
 table{width:100%;border-collapse:collapse;font-size:16px}
 th,td{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left}
 td.tok{font-family:"Courier New",monospace;font-size:13px;color:#555;max-width:230px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
 button.use{font-family:inherit;font-size:15px;cursor:pointer}
 tr.new{background:#fff9d6}
 .muted{color:#777;font-size:16px}
 table.canaux td,table.canaux th{font-size:15px;vertical-align:top}
 td.fp{font-family:"Courier New",monospace;font-size:12px;word-break:break-all;max-width:330px}
 td.canal{font-weight:bold} td.canal.HTTP{color:#a33} td.canal.HTTPS,td.canal.SSH{color:#16702e}
 .hash{font-family:"Courier New",monospace;font-size:13px;color:#555;word-break:break-all;margin-top:8px}
</style></head>
<body>
<div class="panel">
 <div class="panel-title">Serveur — Réception et déchiffrement</div>
 <p class="info">Adresse IP de ce serveur (à saisir sur le client) : <code>{{ ip }}</code></p>

 <div class="box">
  <h3>Canaux de communication</h3>
  <table class="canaux">
   <tr><th>Canal</th><th>Port</th><th>Sécurité du transport</th><th>Identité du serveur (à comparer sur le client)</th></tr>
   <tr><td>HTTP</td><td>{{ port }}</td><td>aucune — seul le contenu est chiffré</td><td>—</td></tr>
   <tr><td>HTTPS</td><td>{{ https_port }}</td><td>TLS (certificat X.509 auto-signé)</td><td class="fp">{{ https_empreinte }}</td></tr>
   <tr><td>SSH</td><td>{{ ssh_port }}</td><td>SSH-2 — utilisateur <code>{{ ssh_user }}</code>, mot de passe <code>{{ ssh_pass }}</code></td><td class="fp">{{ ssh_empreinte }}</td></tr>
  </table>
 </div>

 <div class="box">
  <h3>Messages reçus</h3>
  <div id="noMsg" class="muted">Aucun message reçu pour l’instant. En attente du client…</div>
  <table id="msgTable" style="display:none">
   <thead><tr><th>N°</th><th>Heure</th><th>Algorithme</th><th>Contenu</th><th>Canal</th><th>Taille</th><th>Expéditeur</th><th>Message chiffré</th><th></th></tr></thead>
   <tbody id="msgBody"></tbody>
  </table>
 </div>

 <div class="box">
  <h3>Algorithme</h3>
  <label class="opt"><input type="radio" name="algo" value="AES" checked>AES</label>
  <label class="opt"><input type="radio" name="algo" value="RSA">RSA</label>
  <label class="opt"><input type="radio" name="algo" value="ELGAMAL">ElGamal</label>
  <label class="opt"><input type="radio" name="algo" value="DIFFIE_HELLMAN">Diffie-Hellman</label>
 </div>

 <div class="box">
  <h3>1. Type de contenu</h3>
  <label class="opt"><input type="radio" name="contenu" value="TEXTE" checked>Texte</label>
  <label class="opt"><input type="radio" name="contenu" value="IMAGE">Image</label>
  <label class="opt"><input type="radio" name="contenu" value="VIDEO">Vidéo</label>
 </div>

 <div class="box">
  <h3>2. Clé</h3>
  <div id="keyAES" class="row">Mot de passe :
   <input type="password" id="password" autocomplete="off">
   <button type="button" class="linkbtn" id="toggle">Afficher</button>
  </div>
  <div id="keyAsym" class="muted" style="display:none">
   Clé privée du serveur chargée automatiquement (dossier « cles/ »).
  </div>
 </div>

 <div class="box">
  <h3>3. Entrée — message chiffré à déchiffrer</h3>
  <textarea id="input" placeholder="Cliquez sur « Utiliser » dans la liste ci-dessus, ou collez un message chiffré ici."></textarea>
  <div id="inputInfo" class="muted"></div>
 </div>

 <div class="box">
  <h3>4. Résultat — contenu déchiffré</h3>
  <div id="result" class="result empty">Votre résultat apparaîtra ici après l’opération.</div>
 </div>

 <div class="actions"><button class="main" id="go">Déchiffrer</button></div>
 <div class="status" id="status">Statut : En attente — aucune opération effectuée.</div>
</div>

<script>
const $ = id => document.getElementById(id);
const NAMES = {AES:"AES", RSA:"RSA", ELGAMAL:"ElGamal", DIFFIE_HELLMAN:"Diffie-Hellman"};
const TYPES = {TEXTE:"Texte", IMAGE:"Image", VIDEO:"Vidéo"};
let known = 0, firstLoad = true, selectedId = null, mediaUrl = null;

function radio(name){ return document.querySelector('input[name='+name+']:checked').value; }
function setRadio(name, v){ document.querySelector('input[name='+name+'][value='+v+']').checked = true; updateKey(); }
function algo(){ return radio("algo"); }
function updateKey(){
  const aes = algo() === "AES";
  $("keyAES").style.display = aes ? "flex" : "none";
  $("keyAsym").style.display = aes ? "none" : "block";
}
document.querySelectorAll('input[name=algo]').forEach(r => r.addEventListener("change", updateKey));
$("toggle").onclick = () => {
  const p = $("password"); const show = p.type === "password";
  p.type = show ? "text" : "password"; $("toggle").textContent = show ? "Masquer" : "Afficher";
};
// Si l'utilisateur colle lui-même un message, on oublie le message sélectionné dans la liste.
$("input").addEventListener("input", () => { selectedId = null; $("inputInfo").textContent = ""; });
function status(t){ $("status").textContent = "Statut : " + t; }
function clearResult(){
  if (mediaUrl){ URL.revokeObjectURL(mediaUrl); mediaUrl = null; }
  const r = $("result"); r.className = "result empty"; r.textContent = "Votre résultat apparaîtra ici après l’opération.";
}
function show(text, cls){ clearResult(); const r = $("result"); r.className = "result " + (cls||""); r.textContent = text; }

function showMedia(res){
  clearResult();
  const bytes = Uint8Array.from(atob(res.data), c => c.charCodeAt(0));
  mediaUrl = URL.createObjectURL(new Blob([bytes], {type: res.mime || "application/octet-stream"}));
  const r = $("result"); r.className = "result"; r.textContent = "";
  const el = document.createElement(res.contenu === "IMAGE" ? "img" : "video");
  el.src = mediaUrl; if (res.contenu === "VIDEO") el.controls = true;
  r.appendChild(el);
  const a = document.createElement("a"); a.href = mediaUrl; a.download = res.nom || "fichier_dechiffre";
  a.textContent = "Télécharger « " + (res.nom || "fichier") + " » (" + res.taille + ")";
  r.appendChild(a);
}

async function loadMessages(){
  try {
    const list = await (await fetch("/api/messages")).json();
    if (!list.length) return;
    $("noMsg").style.display = "none"; $("msgTable").style.display = "table";
    if (list.length === known) return;
    const body = $("msgBody"); body.innerHTML = "";
    list.slice().reverse().forEach(m => {
      const tr = document.createElement("tr");
      if (!firstLoad && m.id > known) tr.className = "new";
      [m.id, m.time, NAMES[m.algo], TYPES[m.contenu], m.canal, m.taille, m.sender].forEach((v, i) => {
        const td = document.createElement("td"); td.textContent = v;
        if (i === 4){ td.className = "canal " + m.canal; td.title = m.details; }
        tr.appendChild(td);
      });
      const tok = document.createElement("td"); tok.className = "tok"; tok.textContent = m.apercu; tr.appendChild(tok);
      const b = document.createElement("button"); b.className = "use"; b.textContent = "Utiliser";
      b.onclick = () => {
        selectedId = m.id;
        $("input").value = m.apercu + (m.apercu.length >= 3000 ? " …" : "");
        $("inputInfo").textContent = "Message n°" + m.id + " sélectionné — " + TYPES[m.contenu] + ", " + m.taille + " chiffrés (aperçu ci-dessus).";
        setRadio("algo", m.algo); setRadio("contenu", m.contenu); clearResult();
        status("Message n°" + m.id + " chargé (" + NAMES[m.algo] + ", " + TYPES[m.contenu] + ") — cliquez sur « Déchiffrer »."); };
      const td = document.createElement("td"); td.appendChild(b); tr.appendChild(td);
      body.appendChild(tr);
    });
    if (!firstLoad) status("Nouveau message reçu (n°" + list[list.length-1].id + ").");
    known = list.length; firstLoad = false;
  } catch(e) { /* serveur momentanément indisponible */ }
}

$("go").onclick = async () => {
  const token = $("input").value.trim();
  if (!selectedId && !token){ status("Erreur — aucun message chiffré à déchiffrer."); return; }
  if (algo() === "AES" && !$("password").value){ status("Erreur — saisissez le mot de passe AES."); return; }
  status("Déchiffrement en cours…");
  const payload = {algo: algo(), contenu: radio("contenu"), password: $("password").value};
  if (selectedId) payload.id = selectedId; else payload.token = token;
  const res = await (await fetch("/api/decrypt", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify(payload)})).json();
  if (res.ok){
    if (res.contenu === "TEXTE") show(res.text); else showMedia(res);
    if (res.sha256_verified){
      const h = document.createElement("div"); h.className = "hash"; h.textContent = "SHA-256 : " + res.sha256;
      $("result").appendChild(h);
    }
    status("Succès — " + TYPES[res.contenu].toLowerCase() + " déchiffré(e) avec " + NAMES[res.algo] +
      (res.sha256_verified ? " ; empreinte SHA-256 vérifiée ✔" : " ; ancien message sans empreinte SHA-256") + ".");
  }
  else { show(res.error, "error"); status("Échec — " + res.error); }
};

updateKey(); loadMessages(); setInterval(loadMessages, 2000);
</script>
</body></html>
"""

if __name__ == "__main__":
    print("=" * 60)
    print(f" Serveur démarré. Ouvrez http://localhost:{PORT} dans Firefox.")
    print(f" Adresse à saisir sur le client : {IP}")
    print(f" HTTPS : port {cs.HTTPS_PORT} — empreinte du certificat :")
    print(f"         {HTTPS_EMPREINTE}")
    print(f" SSH   : port {cs.SSH_PORT} — empreinte de la clé d'hôte : {SSH_EMPREINTE}")
    print(f"         utilisateur « {cs.SSH_UTILISATEUR} », mot de passe « {cs.SSH_MOT_DE_PASSE} »")
    print("=" * 60)
    cs.demarrer_https(app, HTTPS_CERT, HTTPS_KEY)
    cs.demarrer_ssh(SSH_HOST_KEY, cles_publiques, ajouter_message)
    app.run(host="0.0.0.0", port=PORT, debug=False, threaded=True)
