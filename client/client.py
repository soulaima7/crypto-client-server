"""
client.py — VM CLIENT : chiffre un message, une image ou une vidéo et l'envoie au serveur.

Lancer :   python3 client.py
Ouvrir :   http://localhost:5001   (dans Firefox, sur la VM client)

- AES     : chiffré avec un mot de passe ; le serveur doit saisir le MÊME mot de passe.
- RSA     : chiffré avec la clé publique RSA du serveur (récupérée automatiquement).
- ElGamal : chiffré avec la clé publique ElGamal du serveur (récupérée automatiquement).
- Diffie-Hellman : établit un secret partagé, puis chiffre avec AES-GCM.

Contenus : Texte, Image ou Vidéo. Pour les images et vidéos, RSA et ElGamal
utilisent le chiffrement hybride (clé AES aléatoire protégée par RSA/ElGamal).

Canal de communication (voir canaux_client.py) : HTTP (en clair), HTTPS (TLS) ou SSH.
"""
import mimetypes

from flask import Flask, jsonify, render_template_string, request

import canaux_client as cc
import crypto_utils as cu

PORT = 5001
MAX_FICHIER_MO = 50                     # taille maximale d'une image / vidéo

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = (MAX_FICHIER_MO + 5) * 1024 * 1024


def options_canal(source) -> dict:
    return {"ssh_utilisateur": source.get("ssh_user", ""),
            "ssh_mot_de_passe": source.get("ssh_pass", "")}


@app.errorhandler(413)
def trop_gros(_):
    return jsonify({"ok": False, "error": f"Fichier trop volumineux (maximum {MAX_FICHIER_MO} Mo)."}), 413


@app.post("/api/test")
def test_connection():
    data = request.get_json() or {}
    canal = (data.get("canal") or "HTTP").upper()
    journal = []
    try:
        cc.appeler(canal, data.get("server", ""), "public_keys", journal=journal,
                   **options_canal(data))
        return jsonify({"ok": True, "journal": journal})
    except cc.ErreurCanal as e:
        return jsonify({"ok": False, "error": str(e), "journal": journal})


@app.post("/api/oublier")
def oublier():
    cc.oublier_empreintes()
    return jsonify({"ok": True})


@app.post("/api/send")
def send():
    form = request.form                       # envoi en multipart (texte + fichier)
    algo = (form.get("algo") or "AES").upper()
    contenu = (form.get("contenu") or "TEXTE").upper()
    canal = (form.get("canal") or "HTTP").upper()
    journal = []
    try:
        if contenu == "TEXTE":
            data = form.get("text", "")
            if not data.strip():
                raise ValueError("Le message est vide.")
            nom, mime = "", "text/plain"
        else:
            fichier = request.files.get("file")
            if not fichier or not fichier.filename:
                raise ValueError("Choisissez un fichier " +
                                 ("image." if contenu == "IMAGE" else "vidéo."))
            data = fichier.read()
            nom = fichier.filename
            mime = fichier.mimetype or ""
            if not mime or mime == "application/octet-stream":   # type inconnu : on devine
                mime = mimetypes.guess_type(nom)[0] or mime
            attendu = "image/" if contenu == "IMAGE" else "video/"
            if mime.split("/")[0] in ("image", "video", "audio", "text") and not mime.startswith(attendu):
                raise ValueError(f"Le fichier « {nom} » n'est pas "
                                 + ("une image." if contenu == "IMAGE" else "une vidéo."))
        keys = None
        if algo in ("RSA", "ELGAMAL", "DIFFIE_HELLMAN"):
            journal.append("— Étape 1 : récupération des clés publiques du serveur —")
            keys = cc.appeler(canal, form.get("server", ""), "public_keys",
                              journal=journal, **options_canal(form))
        token = cu.encrypt(algo, data, contenu=contenu, nom=nom, mime=mime,
                           password=form.get("password", ""), public_keys=keys)
        journal.append(f"— Étape {2 if keys else 1} : contenu chiffré localement avec "
                       f"{cu.NOMS_ALGOS[algo]}, puis envoi au serveur —")
        answer = cc.appeler(canal, form.get("server", ""), "receive", token=token,
                            journal=journal, timeout=180, **options_canal(form))
        if not answer.get("ok"):
            raise ValueError(answer.get("error", "Le serveur a refusé le message."))
        journal.append(f"✔ Le serveur a bien reçu le message (n°{answer['id']}).")
        return jsonify({"ok": True, "apercu": token[:4000], "longueur": len(token),
                        "id": answer["id"], "journal": journal,
                        "mode": "hybride" if contenu != "TEXTE" and algo in ("RSA", "ELGAMAL") else ""})
    except (ValueError, cc.ErreurCanal) as e:
        return jsonify({"ok": False, "error": str(e), "journal": journal})


@app.get("/")
def index():
    return render_template_string(PAGE, max_mo=MAX_FICHIER_MO)


PAGE = r"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<title>Client — Chiffrement</title>
<style>
 body{font-family:Georgia,"Times New Roman",serif;margin:0;padding:30px 20px;color:#222;background:#fff}
 .panel{max-width:960px;margin:20px auto;border:2px solid #2f55a0;border-radius:8px;background:#eee;padding:34px 24px 22px;position:relative}
 .panel-title{position:absolute;top:-17px;left:14px;background:#2f55a0;color:#fff;font-weight:bold;padding:4px 18px;border-radius:3px;font-size:20px}
 .box{background:#fff;border:1px solid #c8c8c8;border-radius:5px;padding:14px 20px;margin-bottom:26px}
 .box h3{margin:0 0 10px;font-size:19px}
 label.opt{margin-right:60px;font-size:19px;cursor:pointer}
 input[type=radio]{transform:scale(1.4);margin-right:8px}
 .row{display:flex;align-items:center;gap:14px;font-size:18px}
 input[type=text],input[type=password]{font-size:18px;padding:8px;width:420px;border:1px solid #aaa}
 input[type=file]{font-family:inherit;font-size:17px}
 .linkbtn{background:none;border:none;font-family:inherit;font-size:18px;cursor:pointer}
 .small{font-family:inherit;font-size:16px;padding:6px 12px;cursor:pointer}
 textarea{width:100%;height:95px;font-family:Georgia,serif;font-size:17px;box-sizing:border-box;padding:8px}
 #preview img,#preview video{max-width:100%;max-height:300px;display:block;margin-top:12px;border:1px solid #ddd}
 .result{background:#ecfdec;border:1px solid #0a0;min-height:90px;max-height:220px;overflow:auto;padding:12px;font-family:"Courier New",monospace;font-size:14px;white-space:pre-wrap;word-break:break-all}
 .result.empty{color:#8a9a8a;font-family:Georgia,serif;font-size:18px}
 .result.error{background:#fdecec;border-color:#c00;color:#900;font-family:Georgia,serif;font-size:18px}
 .actions{overflow:hidden;margin-bottom:22px}
 button.main{font-family:inherit;font-size:19px;font-weight:bold;padding:10px 22px;background:#e6e6e6;border:1px solid #aaa;cursor:pointer;float:right}
 button.main:hover{background:#dcdcdc}
 button.main:disabled{opacity:.6;cursor:wait}
 .status{border:1px solid #aaa;background:#fff;padding:8px 14px;font-size:17px;width:65%}
 .muted{color:#777;font-size:16px}
 .canalinfo{margin-top:10px}
 .journal{background:#1e1e2e;color:#d6d6e0;border-radius:4px;min-height:60px;max-height:340px;overflow:auto;padding:10px 14px;font-family:"Courier New",monospace;font-size:13.5px;line-height:1.55}
 .journal div{white-space:pre-wrap;word-break:break-word}
 .journal .ok{color:#7ee787} .journal .warn{color:#f2cc60} .journal .err{color:#ff7b72} .journal .step{color:#79c0ff;font-weight:bold;margin-top:4px}
 .journal.empty{color:#8a8aa0;font-family:Georgia,serif;font-size:16px}
</style></head>
<body>
<div class="panel">
 <div class="panel-title">Client — Chiffrement et envoi (Texte / Image / Vidéo — HTTP / HTTPS / SSH)</div>

 <div class="box">
  <h3>Algorithme</h3>
  <label class="opt"><input type="radio" name="algo" value="AES" checked>AES</label>
  <label class="opt"><input type="radio" name="algo" value="RSA">RSA</label>
  <label class="opt"><input type="radio" name="algo" value="ELGAMAL">ElGamal</label>
  <label class="opt"><input type="radio" name="algo" value="DIFFIE_HELLMAN">Diffie-Hellman</label>
 </div>

 <div class="box">
  <h3>1. Serveur</h3>
  <div class="row">Adresse IP :
   <input type="text" id="server" placeholder="ex. 192.168.80.130">
   <button type="button" class="small" id="test">Tester la connexion</button>
  </div>
 </div>

 <div class="box">
  <h3>2. Canal de communication</h3>
  <label class="opt"><input type="radio" name="canal" value="HTTP">HTTP</label>
  <label class="opt"><input type="radio" name="canal" value="HTTPS" checked>HTTPS (TLS)</label>
  <label class="opt"><input type="radio" name="canal" value="SSH">SSH</label>
  <div id="sshBox" class="row canalinfo" style="display:none">Utilisateur SSH :
   <input type="text" id="sshUser" value="tpcrypto" style="width:150px">
   Mot de passe SSH : <input type="password" id="sshPass" value="" style="width:150px">
  </div>
  <div id="canalInfo" class="muted canalinfo"></div>
  <div class="canalinfo"><button type="button" class="small" id="forget">Oublier les empreintes enregistrées</button></div>
 </div>

 <div class="box">
  <h3>3. Type de contenu</h3>
  <label class="opt"><input type="radio" name="contenu" value="TEXTE" checked>Texte</label>
  <label class="opt"><input type="radio" name="contenu" value="IMAGE">Image</label>
  <label class="opt"><input type="radio" name="contenu" value="VIDEO">Vidéo</label>
 </div>

 <div class="box">
  <h3>4. Clé</h3>
  <div id="keyAES" class="row">Mot de passe :
   <input type="password" id="password" autocomplete="off">
   <button type="button" class="linkbtn" id="toggle">Afficher</button>
  </div>
  <div id="keyAsym" class="muted" style="display:none"></div>
 </div>

 <div class="box">
  <h3 id="inputTitle">5. Entrée — message à envoyer</h3>
  <textarea id="input" placeholder="Écrivez votre message ici…"></textarea>
  <div id="fileBox" style="display:none">
   <input type="file" id="file">
   <div class="muted" id="fileInfo">Taille maximale : {{ max_mo }} Mo.</div>
   <div id="preview"></div>
  </div>
 </div>

 <div class="box">
  <h3>6. Intégrité du contenu</h3>
  <div class="muted">Une empreinte SHA-256 est calculée automatiquement, intégrée au contenu chiffré et vérifiée par le serveur après déchiffrement.</div>
 </div>

 <div class="box">
  <h3>7. Résultat — contenu chiffré envoyé</h3>
  <div id="result" class="result empty">Votre résultat apparaîtra ici après l’opération.</div>
 </div>

 <div class="box">
  <h3>8. Journal de connexion — étapes du protocole</h3>
  <div id="journal" class="journal empty">Les étapes de la connexion (poignée de main TLS, échange de clé SSH…) apparaîtront ici.</div>
 </div>

 <div class="actions"><button class="main" id="go">Chiffrer et envoyer</button></div>
 <div class="status" id="status">Statut : En attente — aucune opération effectuée.</div>
</div>

<script>
const $ = id => document.getElementById(id);
const NAMES = {AES:"AES", RSA:"RSA", ELGAMAL:"ElGamal", DIFFIE_HELLMAN:"Diffie-Hellman"};
const TYPES = {TEXTE:"Texte", IMAGE:"Image", VIDEO:"Vidéo"};
const MAX = {{ max_mo }} * 1024 * 1024;
let previewUrl = null;

function radio(name){ return document.querySelector('input[name='+name+']:checked').value; }
function algo(){ return radio("algo"); }
function contenu(){ return radio("contenu"); }
function canal(){ return radio("canal"); }
const CANAL_INFO = {
  HTTP:  "Port 5000 — transport EN CLAIR : un espion sur le réseau voit le message chiffré et peut le modifier ; l’identité du serveur n’est pas vérifiée.",
  HTTPS: "Port 5443 — TLS : le transport est chiffré et authentifié. Le serveur prouve son identité avec son certificat (empreinte vérifiée par le client).",
  SSH:   "Port 2222 — SSH-2 : échange de clé Diffie-Hellman, clé d’hôte du serveur vérifiée, puis authentification de l’utilisateur par mot de passe dans le tunnel chiffré."
};
function updateCanal(){
  $("sshBox").style.display = canal() === "SSH" ? "flex" : "none";
  $("canalInfo").textContent = CANAL_INFO[canal()];
}
document.querySelectorAll('input[name=canal]').forEach(r => r.addEventListener("change", updateCanal));
function showJournal(lines){
  const j = $("journal"); j.innerHTML = ""; j.className = "journal";
  if (!lines || !lines.length){ j.className = "journal empty"; j.textContent = "Aucune étape."; return; }
  lines.forEach(l => {
    const d = document.createElement("div"); d.textContent = l;
    if (l.startsWith("—")) d.className = "step";
    else if (l.startsWith("✔")) d.className = "ok";
    else if (l.startsWith("⚠")) d.className = "warn";
    else if (l.startsWith("✘")) d.className = "err";
    j.appendChild(d);
  });
}
function canalParams(o){ o.canal = canal(); o.ssh_user = $("sshUser").value; o.ssh_pass = $("sshPass").value; return o; }
function sizeText(n){ return n < 1024*1024 ? (n/1024).toFixed(1) + " Ko" : (n/1024/1024).toFixed(1) + " Mo"; }

function updateKey(){
  const a = algo(), aes = a === "AES", media = contenu() !== "TEXTE";
  $("keyAES").style.display = aes ? "flex" : "none";
  $("keyAsym").style.display = aes ? "none" : "block";
  $("keyAsym").textContent =
    a === "DIFFIE_HELLMAN" ? "Clé publique récupérée automatiquement. Diffie-Hellman établit un secret partagé, puis AES-GCM chiffre le contenu." :
    media ? "Clé publique du serveur récupérée automatiquement. Chiffrement hybride : " + NAMES[a] + " chiffre une clé AES aléatoire, AES-GCM chiffre le fichier." :
            "Clé publique du serveur récupérée automatiquement — seul le serveur peut déchiffrer.";
}
function updateContenu(){
  const c = contenu();
  $("input").style.display = c === "TEXTE" ? "block" : "none";
  $("fileBox").style.display = c === "TEXTE" ? "none" : "block";
  $("inputTitle").textContent = "5. Entrée — " + (c === "TEXTE" ? "message à envoyer" : c === "IMAGE" ? "image à envoyer" : "vidéo à envoyer");
  $("file").accept = c === "IMAGE" ? "image/*" : "video/*";
  $("file").value = ""; clearPreview(); updateKey();
}
function clearPreview(){
  if (previewUrl){ URL.revokeObjectURL(previewUrl); previewUrl = null; }
  $("preview").innerHTML = ""; $("fileInfo").textContent = "Taille maximale : {{ max_mo }} Mo.";
}
document.querySelectorAll('input[name=algo]').forEach(r => r.addEventListener("change", updateKey));
document.querySelectorAll('input[name=contenu]').forEach(r => r.addEventListener("change", updateContenu));

$("file").addEventListener("change", () => {
  clearPreview();
  const f = $("file").files[0]; if (!f) return;
  $("fileInfo").textContent = f.name + " — " + sizeText(f.size) + (f.size > MAX ? " (trop volumineux !)" : "");
  previewUrl = URL.createObjectURL(f);
  const el = document.createElement(contenu() === "IMAGE" ? "img" : "video");
  el.src = previewUrl; if (contenu() === "VIDEO") el.controls = true;
  $("preview").appendChild(el);
});

$("toggle").onclick = () => {
  const p = $("password"); const show = p.type === "password";
  p.type = show ? "text" : "password"; $("toggle").textContent = show ? "Masquer" : "Afficher";
};
function status(t){ $("status").textContent = "Statut : " + t; }
function show(text, cls){ const r = $("result"); r.className = "result " + (cls||""); r.textContent = text; }
try { $("server").value = localStorage.getItem("serverIp") || ""; } catch(e) {}
$("server").addEventListener("change", () => { try { localStorage.setItem("serverIp", $("server").value); } catch(e) {} });

$("test").onclick = async () => {
  status("Test de la connexion (" + canal() + ")…");
  const res = await (await fetch("/api/test", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify(canalParams({server: $("server").value}))})).json();
  showJournal(res.journal);
  status(res.ok ? "Connexion " + canal() + " réussie — le serveur répond." : "Échec — " + res.error);
};

$("forget").onclick = async () => {
  await fetch("/api/oublier", {method:"POST"});
  status("Empreintes oubliées — la prochaine connexion HTTPS/SSH les enregistrera de nouveau.");
};

$("go").onclick = async () => {
  const c = contenu();
  if (algo() === "AES" && !$("password").value){ status("Erreur — saisissez un mot de passe pour AES."); return; }
  if (c !== "TEXTE"){
    const f = $("file").files[0];
    if (!f){ status("Erreur — choisissez " + (c === "IMAGE" ? "une image." : "une vidéo.")); return; }
    if (f.size > MAX){ status("Erreur — fichier trop volumineux (maximum {{ max_mo }} Mo)."); return; }
  }
  const fd = new FormData();
  fd.append("server", $("server").value); fd.append("algo", algo()); fd.append("contenu", c);
  fd.append("password", $("password").value);
  const p = canalParams({}); Object.keys(p).forEach(k => fd.append(k, p[k]));
  if (c === "TEXTE") fd.append("text", $("input").value); else fd.append("file", $("file").files[0]);
  status("Chiffrement et envoi en cours…" + (c === "VIDEO" ? " (une vidéo peut prendre quelques secondes)" : ""));
  $("go").disabled = true;
  try {
    const res = await (await fetch("/api/send", {method:"POST", body: fd})).json();
    if (res.ok){
      show(res.apercu + (res.longueur > res.apercu.length ? "\n\n… (" + res.longueur.toLocaleString("fr-FR") + " caractères au total)" : ""));
      status("Succès — " + TYPES[c].toLowerCase() + " chiffré(e) avec " + NAMES[algo()] +
             (res.mode ? " (mode hybride)" : "") + ", empreinte SHA-256 incluse, envoyé(e) par " + canal() + " (n°" + res.id + ").");
    }
    else { show(res.error, "error"); status("Échec — " + res.error); }
    showJournal(res.journal);
  } catch(e) { show("Erreur inattendue : " + e, "error"); status("Échec — erreur inattendue."); }
  $("go").disabled = false;
};
updateContenu(); updateCanal();
</script>
</body></html>
"""

if __name__ == "__main__":
    print("=" * 60)
    print(f" Client démarré. Ouvrez http://localhost:{PORT} dans Firefox.")
    print("=" * 60)
    app.run(host="127.0.0.1", port=PORT, debug=False, threaded=True)
