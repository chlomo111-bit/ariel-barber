#!/usr/bin/env node
/* Remet un nouveau mot de passe à un utilisateur de l'admin d'un salon (format data.enc.json v2).
   Utilise le compte admin du bot (dans le .env du bot) pour ouvrir la clé des données,
   puis la ré-enferme avec le nouveau mot de passe choisi. Aucun secret n'est affiché.
   Usage sur le serveur :  node reset-pass.js [nom-pm2-du-bot]   (par défaut : ariel) */
const fs = require("fs"), path = require("path"), cp = require("child_process"), readline = require("readline");
const wc = require("crypto").webcrypto;
const APP = process.argv[2] || "ariel";

function botDir() {
  const list = JSON.parse(cp.execSync("pm2 jlist", { encoding: "utf8" }));
  const p = list.find(x => x.name === APP);
  if (!p) throw new Error("Bot pm2 « " + APP + " » introuvable.");
  return p.pm2_env.pm_cwd || path.dirname(p.pm2_env.pm_exec_path);
}
function readEnv(dir) {
  const env = {};
  for (const l of fs.readFileSync(path.join(dir, ".env"), "utf8").split(/\r?\n/)) {
    const m = l.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
    if (m) env[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
  return env;
}
function ask(q, hidden) {
  return new Promise(res => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    if (hidden) rl._writeToOutput = s => { if (s.includes(q)) process.stdout.write(s); };
    rl.question(q, a => { rl.close(); if (hidden) process.stdout.write("\n"); res(a); });
  });
}
const b64e = b => Buffer.from(b).toString("base64");
const b64d = s => new Uint8Array(Buffer.from(s, "base64"));
async function dk(pass, salt) {
  const base = await wc.subtle.importKey("raw", new TextEncoder().encode(pass), "PBKDF2", false, ["deriveKey"]);
  return wc.subtle.deriveKey({ name: "PBKDF2", salt, iterations: 150000, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function unwrap(pass, k) { return new Uint8Array(await wc.subtle.decrypt({ name: "AES-GCM", iv: b64d(k.iv) }, await dk(pass, b64d(k.salt)), b64d(k.ct))); }
async function wrap(pass, raw) {
  const salt = wc.getRandomValues(new Uint8Array(16)), iv = wc.getRandomValues(new Uint8Array(12));
  const ct = await wc.subtle.encrypt({ name: "AES-GCM", iv }, await dk(pass, salt), raw);
  return { salt: b64e(salt), iv: b64e(iv), ct: b64e(new Uint8Array(ct)) };
}

(async () => {
  const dir = botDir(), env = readEnv(dir);
  const owner = env.GH_OWNER || "chlomo111-bit", repo = env.GH_REPO || "ariel-barber";
  const botUser = String(env.ADMIN_USER || "").trim().toLowerCase();
  if (!env.GH_TOKEN || !botUser || !env.ADMIN_PASSWORD) throw new Error("Le .env du bot est incomplet.");
  const api = "https://api.github.com/repos/" + owner + "/" + repo + "/contents/data.enc.json";
  const H = { Authorization: "Bearer " + env.GH_TOKEN, Accept: "application/vnd.github+json", "User-Agent": "reset-pass" };
  const get = async () => { const r = await fetch(api + "?ref=main&t=" + Date.now(), { headers: H }); if (!r.ok) throw new Error("GitHub " + r.status); const j = await r.json(); return { sha: j.sha, o: JSON.parse(Buffer.from(j.content, "base64").toString("utf8")) }; };

  console.log("Salon : " + repo);
  const first = await get();
  if (first.o.v !== 2) throw new Error("Format de données inattendu.");
  console.log("Utilisateurs : " + Object.keys(first.o.keys).filter(u => u !== botUser).join(", "));
  const user = ((await ask("Utilisateur à réinitialiser [chlomo.assouline] : ")).trim().toLowerCase()) || "chlomo.assouline";
  if (user === botUser) throw new Error("On ne touche pas au compte du bot.");
  if (!/^[a-z0-9._-]{2,40}$/.test(user)) throw new Error("Nom d'utilisateur invalide.");
  const p1 = await ask("Nouveau mot de passe (rien ne s'affiche) : ", true);
  const p2 = await ask("Encore une fois : ", true);
  if (p1 !== p2) throw new Error("Les deux mots de passe ne sont pas identiques.");
  if (p1.length < 6) throw new Error("6 caractères minimum.");

  console.log("Pause du bot quelques secondes…");
  cp.execSync("pm2 stop " + APP, { stdio: "ignore" });
  try {
    await new Promise(r => setTimeout(r, 3000));
    for (let i = 0; i < 3; i++) {
      const { sha, o } = await get();
      const raw = await unwrap(env.ADMIN_PASSWORD, o.keys[botUser]);
      o.keys[user] = await wrap(p1, raw);
      const check = await unwrap(p1, o.keys[user]);
      if (Buffer.compare(Buffer.from(check), Buffer.from(raw)) !== 0) throw new Error("Vérification ratée.");
      const body = { message: "reset password " + user, content: Buffer.from(JSON.stringify(o), "utf8").toString("base64"), sha, branch: "main" };
      const r = await fetch(api, { method: "PUT", headers: Object.assign({ "Content-Type": "application/json" }, H), body: JSON.stringify(body) });
      if (r.ok) { console.log("✅ Nouveau mot de passe enregistré pour « " + user + " »."); return; }
      if (r.status !== 409 && r.status !== 422) throw new Error("GitHub " + r.status);
    }
    throw new Error("Conflit répété avec GitHub, réessaie.");
  } finally {
    cp.execSync("pm2 start " + APP, { stdio: "ignore" });
    console.log("Bot relancé.");
  }
})().catch(e => { console.error("❌ " + e.message); process.exit(1); });
