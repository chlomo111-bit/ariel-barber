/*
 * Ariel booking bot — runs on Shlomo's computer.
 *  - connects to WhatsApp with a QR code (dedicated bot number)
 *  - opens a free public tunnel (cloudflared) and writes its address into config.json on GitHub
 *  - customer site: sends a 4-digit code on WhatsApp, then books the appointment directly
 *  - sends the customer a confirmation + calendar link, notifies Ariel, reminds the customer before the appointment
 *  - admin page "וואטסאפ": status, QR, log, test message, disconnect
 * Data: same files as the site (config.json public, data.enc.json encrypted with the admin password).
 */
process.env.TZ = "Asia/Jerusalem";
const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
const { spawn } = require("node:child_process");
const { webcrypto: wc, createHash, randomInt, generateKeyPairSync, privateDecrypt, createPrivateKey, createPublicKey, createDecipheriv, createCipheriv, publicEncrypt, randomBytes, constants: CC } = require("node:crypto");
const zlib = require("node:zlib");
const baileys = require("baileys");
const makeWASocket = baileys.default;
const { useMultiFileAuthState, DisconnectReason, fetchLatestBaileysVersion, fetchLatestWaWebVersion, Browsers, makeCacheableSignalKeyStore } = baileys;
const pino = require("pino");
const qrTerm = require("qrcode-terminal");

/* ---------- settings (.env next to this file) ---------- */
function loadEnv() {
  const f = path.join(__dirname, ".env");
  if (!fs.existsSync(f)) { console.error("חסר קובץ .env — העתק את .env.example ל-.env ומלא אותו."); process.exit(1); }
  for (const line of fs.readFileSync(f, "utf8").split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z_]+)\s*=\s*(.*)\s*$/);
    if (m) process.env[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
}
loadEnv();
const GH = { owner: process.env.GH_OWNER || "chlomo111-bit", repo: process.env.GH_REPO || "ariel-barber", branch: "main" };
const GH_TOKEN = process.env.GH_TOKEN;
const ADMIN_USER = String(process.env.ADMIN_USER || "").trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const PORT = +(process.env.PORT || 8787);
const BOT_PHONE = String(process.env.BOT_PHONE || "").replace(/\D/g, "").replace(/^0/, "972"); // number of the bot, for a pairing code instead of a QR
const PUBLIC_URL = process.env.PUBLIC_URL || ""; // optional fixed address (named tunnel); empty = free quick tunnel
if (!GH_TOKEN || !ADMIN_USER || !ADMIN_PASSWORD) { console.error("GH_TOKEN, ADMIN_USER ו-ADMIN_PASSWORD חובה בקובץ .env"); process.exit(1); }
const AUTH_DIR = path.join(__dirname, "wa-session");
/* server-only test key: written next to the bot (readable by root only), never sent anywhere */
const LOCAL_KEY = require("node:crypto").randomBytes(24).toString("hex");
try { fs.writeFileSync(path.join(__dirname, ".local-test-key"), LOCAL_KEY, { mode: 0o600 }); } catch (_) {}

/* ---------- small helpers ---------- */
const pad = n => (n < 10 ? "0" : "") + n;
const toMin = t => { const p = String(t || "0:0").split(":"); return (+p[0]) * 60 + (+p[1] || 0); };
const fromMin = m => pad(Math.floor(m / 60)) + ":" + pad(m % 60);
const ymd = d => d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate());
const parseYmd = s => { const p = s.split("-"); return new Date(+p[0], +p[1] - 1, +p[2]); };
const WD = ["ראשון", "שני", "שלישי", "רביעי", "חמישי", "שישי", "שבת"];
const MO = ["ינואר", "פברואר", "מרץ", "אפריל", "מאי", "יוני", "יולי", "אוגוסט", "ספטמבר", "אוקטובר", "נובמבר", "דצמבר"];
const dateLong = s => { const d = parseYmd(s); return "יום " + WD[d.getDay()] + ", " + d.getDate() + " ב" + MO[d.getMonth()]; };
const normPhone = v => String(v || "").replace(/[\s\-().]/g, "");
const phoneOk = v => { const p = normPhone(v); return /^05\d{8}$/.test(p) || /^\+?9725\d{8}$/.test(p); };
const pLocal = v => normPhone(v).replace(/^\+?972/, "0");
const pIntl = v => { const d = String(v || "").replace(/\D/g, ""); return d.startsWith("972") ? d : d.startsWith("0") ? "972" + d.slice(1) : d; };
const nowMin = () => { const n = new Date(); return n.getHours() * 60 + n.getMinutes(); };
const fill = (tpl, v) => String(tpl || "").replace(/\{(\w+)\}/g, (_, k) => (v[k] != null ? v[k] : ""));

const LOG = [];
function log(type, text) {
  const e = { t: new Date().toISOString(), type, text };
  LOG.unshift(e); if (LOG.length > 200) LOG.pop();
  console.log(new Date().toLocaleString("he-IL"), "[" + type + "]", text);
}

/* ---------- crypto: identical format to the site ---------- */
const enc = new TextEncoder(), dec = new TextDecoder();
const b64e = b => Buffer.from(b).toString("base64");
const b64d = s => new Uint8Array(Buffer.from(s, "base64"));
async function deriveKey(pass, salt) {
  const base = await wc.subtle.importKey("raw", enc.encode(pass), "PBKDF2", false, ["deriveKey"]);
  return wc.subtle.deriveKey({ name: "PBKDF2", salt, iterations: 150000, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function encryptStr(pass, text) {
  const salt = wc.getRandomValues(new Uint8Array(16)), iv = wc.getRandomValues(new Uint8Array(12));
  const ct = await wc.subtle.encrypt({ name: "AES-GCM", iv }, await deriveKey(pass, salt), enc.encode(text));
  return { v: 1, salt: b64e(salt), iv: b64e(iv), ct: b64e(new Uint8Array(ct)) };
}
async function decryptStr(pass, o) {
  const pt = await wc.subtle.decrypt({ name: "AES-GCM", iv: b64d(o.iv) }, await deriveKey(pass, b64d(o.salt)), b64d(o.ct));
  return dec.decode(pt);
}

/* ---------- GitHub storage ---------- */
const shas = {};
async function ghReq(method, p, body) {
  const url = "https://api.github.com/repos/" + GH.owner + "/" + GH.repo + "/contents/" + p + (method === "GET" ? "?ref=" + GH.branch + "&t=" + Date.now() : "");
  const r = await fetch(url, { method, headers: { Authorization: "Bearer " + GH_TOKEN, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ariel-bot" }, body: body ? JSON.stringify(body) : undefined });
  if (r.status === 404 && method === "GET") return null;
  if (!r.ok) { const e = new Error("GitHub " + r.status); e.status = r.status; throw e; }
  return r.json();
}
async function ghGet(p) { const j = await ghReq("GET", p); if (!j) return null; shas[p] = j.sha; return Buffer.from(j.content, "base64").toString("utf8"); }
async function ghPut(p, text, msg) {
  const body = { message: msg, content: Buffer.from(text, "utf8").toString("base64"), branch: GH.branch };
  if (shas[p]) body.sha = shas[p];
  const j = await ghReq("PUT", p, body); shas[p] = j.content.sha;
}
/* read-modify-write with one retry on conflict */
async function updateFile(p, read, write, apply, msg) {
  for (let i = 0; i < 3; i++) {
    const cur = await read();
    const next = apply(cur);
    if (next === null) return cur;
    try { await write(next, msg); return next; }
    catch (e) { if ((e.status === 409 || e.status === 422) && i < 2) continue; throw e; }
  }
}
async function readConfig() { const t = await ghGet("config.json"); return t ? JSON.parse(t) : {}; }
async function writeConfig(o, msg) { await ghPut("config.json", JSON.stringify(o), msg); }
/* data.enc.json v2: {v:2, keys:{user: password-wrapped data key}, iv, ct} — same as the site */
let dataKey = null, dataKeyRaw = null, keysMap = null, fileVersion = 2;
let storeCache = null, storeCacheAt = 0;
async function readStoreCached() { if (!storeCache || Date.now() - storeCacheAt > 120e3) { storeCache = await readStore(); storeCacheAt = Date.now(); } return storeCache; }
async function readStore() {
  const t = await ghGet("data.enc.json");
  if (!t) throw new Error("אין עדיין נתונים. היכנס פעם אחת לניהול באתר לפני הפעלת הבוט.");
  const o = JSON.parse(t);
  if (o.v === 2) {
    fileVersion = 2; keysMap = o.keys || {};
    const k = keysMap[ADMIN_USER];
    if (!k) throw new Error("המשתמש " + ADMIN_USER + " לא קיים בניהול האתר.");
    const raw = new Uint8Array(await wc.subtle.decrypt({ name: "AES-GCM", iv: b64d(k.iv) }, await deriveKey(ADMIN_PASSWORD, b64d(k.salt)), b64d(k.ct)));
    dataKeyRaw = raw; dataKey = await wc.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
    const pt = await wc.subtle.decrypt({ name: "AES-GCM", iv: b64d(o.iv) }, dataKey, b64d(o.ct));
    return JSON.parse(dec.decode(pt)).docs || {};
  }
  fileVersion = 1; dataKeyRaw = null;
  return JSON.parse(await decryptStr(ADMIN_PASSWORD, o)).docs || {};
}
async function writeStore(docs, msg) {
  if (fileVersion === 1) return ghPut("data.enc.json", JSON.stringify(await encryptStr(ADMIN_PASSWORD, JSON.stringify({ docs }))), msg);
  const iv = wc.getRandomValues(new Uint8Array(12));
  const ct = await wc.subtle.encrypt({ name: "AES-GCM", iv }, dataKey, enc.encode(JSON.stringify({ docs })));
  await ghPut("data.enc.json", JSON.stringify({ v: 2, keys: keysMap, iv: b64e(iv), ct: b64e(new Uint8Array(ct)) }), msg);
}
/* admin pages prove they hold the data key */
const adminKey = () => createHash("sha256").update("ariel-bot:" + (dataKeyRaw ? b64e(dataKeyRaw) : ADMIN_PASSWORD)).digest("hex");
/* "trusted device": after one verified booking the site keeps this token, so the same phone on the same device books without a code */
const devTok = phone => createHash("sha256").update("dev:" + adminKey() + ":" + phone).digest("hex").slice(0, 32);
const live = a => a && a.status !== "cancelled";
const busyFrom = docs => { const today = ymd(new Date()); return Object.values(docs).filter(a => live(a) && a.date && a.time && a.date >= today).map(a => ({ d: a.date, s: a.time, m: +a.dur || 0 })); };
async function changeStore(apply, msg) {
  let changed = false;
  const docs = await updateFile("data.enc.json", readStore, writeStore, d => { const r = apply(d); if (r !== null) changed = true; return r; }, msg);
  if (!changed) return docs;
  await updateFile("config.json", readConfig, writeConfig, c => { c.busy = busyFrom(docs); return c; }, "busy times");
  return docs;
}

/* ---------- bot texts (overridable from the admin page: config.bot) ---------- */
const DEFAULT_BOT = {
  otp: "הקוד שלך לקביעת תור אצל {biz}: *{code}*\nהקוד בתוקף ל-10 דקות.",
  confirm: "היי {name} ✂️ התור שלך אצל {biz} נקבע!\n🗓 {date} בשעה {time}\n💈 {service}\n📍 {area}\n\n📅 הוספה ליומן: {cal}\n\nלא מסתדר לך? השיבו *ביטול* ונפנה את המקום למישהו אחר 🙏",
  cancelOk: "התור שלך ב{date} בשעה {time} בוטל ✅\nתודה שעדכנת! מתי שתרצה תור חדש: {site}",
  adminCancel: "❌ תור בוטל{by}\n{name} · {phone}\n{service}\n{date} בשעה {time}",
  reminder: "היי {name}, עוד שעה נתראה 💈\nהיום בשעה {time} אצל {biz}\n📍 {area}",
  adminNew: "📅 תור חדש נקבע\n{name} · {phone}\n{service}\n{date} בשעה {time}",
  cancel: "היי {name}, מצטערים 🙏 התור שלך ב{date} בשעה {time} בוטל.\nאפשר לקבוע תור חדש כאן: {site}",
  autoReply: "היי! 💈 זה המספר האוטומטי של {biz} לאישורים ותזכורות.\n✂️ לקביעת תור (30 שניות): {site}\n💬 לשאלות כתבו ל{biz}: {adminPhone}",
  reminderMin: 60,
  eveRemind: true,
  eveRemindHour: 20,
  eveReminder: "היי {name} 👋 רק להזכיר, מחר נתראה ✂️\n🗓 {date} בשעה {time}\n📍 {area}",
  confirmManual: true,
  notifyAdmin: true,
  sendConfirm: true,
  sendReminder: true,
  maxFuturePerPhone: 2,
  winback: true,
  winbackDays: 14,
  winbackMaxPerDay: 10,
  winbackDaysOfWeek: [3, 4],
  winbackTexts: [
    "היי {first} 👋 סוף השבוע מתקרב, זה הזמן לסדר את השיער ✂️\nקובעים תור כאן: {site}",
    "{first}, עברו כבר כמה שבועות מהתספורת האחרונה 😉 מתי מסדרים?\n{site}",
    "היי {first}! 💈 הגיע הזמן להתחדש? היומן של {biz} פתוח:\n{site}",
    "אהלן {first} ✂️ מגיע לך להיראות חד לסופ״ש.\nלקביעת תור: {site}",
    "{first}, הפייד מתחיל לגדול? 😄 בוא נסדר אותו.\nתור בקליק: {site}",
    "היי {first}, מזמן לא ראינו אותך במספרה 🙂 מחכים לך!\n{site}",
    "סופ״ש בפתח 🎉 {first}, רוצה להגיע מסודר? קובעים כאן:\n{site}",
    "{first}, תזכורת קטנה מ{biz}: הגיע הזמן לתספורת ✂️\n{site}",
    "היי {first} 💈 מתי סוגרים את התספורת הבאה? כאן בקליק:\n{site}",
    "אהלן {first}! שבועיים בלי תספורת זה הרבה 😅 קובעים עכשיו:\n{site}"
  ],
  winbackFooter: "\n\n{biz} · {area} · {adminPhone}\nלהסרה מרשימת התפוצה השיבו *הסר*",
  reviewAsk: true,
  reviewAskMin: 30,
  openRemind: true,
  openRemindHour: 20,
  openRemindText: "היי {biz} 👋\nמחר ({openDay}) ב־{openTime} נפתח היומן לשבועיים הבאים: {from}–{to}.\n\nיש שינויים בשעות או ימי חופש? הוסיפו אותם עכשיו, לפני שהלקוחות מתחילים לקבוע:\n{site}#admin",
  reviewNext: "\n\n✂️ רוצה כבר לשריין את התור הבא? {site}",
  consentAsk: "\n\nרוצה שאזכיר לך כשמגיע הזמן לתספורת הבאה? השיבו *כן* 💈",
  reviewFooter: "\n\n📸 יצאת מרוצה? תייג אותי בסטורי @{ig}",
  reviewTexts: [
    "היי {first}, תודה שבאת היום ✂️ איך יצא? נשמח אם תשאיר ביקורת קצרה, זה לוקח 20 שניות 🙏\n{review}",
    "{first}, מקווים שאתה מרוצה מהתספורת 😎 נשמח לשמוע מה דעתך:\n{review}",
    "תודה {first}! 💈 אם נהנית, ביקורת קטנה עוזרת לנו מאוד:\n{review}",
    "היי {first} 👋 איך התספורת? דרג אותנו בכמה שניות:\n{review}"
  ]
};
const adminPhones = () => { const l = (Array.isArray(CFG.adminPhones) && CFG.adminPhones.length ? CFG.adminPhones : [CFG.wa]).map(pLocal).filter(phoneOk); return [...new Set(l)]; };
/* technical messages (tests, restarts, connection) go to the developer only, never to the salon owner */
const devPhones = () => { const l = String(process.env.STATUS_PHONES || process.env.DEV_PHONES || "0536670760").split(/[,\s]+/).map(x => pLocal(x)).filter(phoneOk); return l.length ? [...new Set(l)] : adminPhones(); };
const SITE_DEFAULT = "https://ariel.barbershops.company/";
/* the site address can be changed from config.json (siteUrl) */
const siteUrl = () => { const u = String((CFG && CFG.siteUrl) || SITE_DEFAULT).trim(); return u.endsWith("/") ? u : u + "/"; };
let CFG = {};
const botSet = () => Object.assign({}, DEFAULT_BOT, CFG.bot || {});
const vars = (a, extra) => {
  const st = botSet();
  return Object.assign({
    biz: (CFG.biz && CFG.biz.name) || "אריאל", area: (CFG.biz && CFG.biz.area) || "", site: siteUrl(),
    adminPhone: CFG.wa || "", name: a.name || "", phone: pLocal(a.phone || ""), service: a.note || "",
    date: a.date ? dateLong(a.date) : "", time: a.time || "", cal: a.date ? calLink(a) : "", reminderMin: st.reminderMin
  }, extra || {});
};
function calLink(a) {
  const st = toMin(a.time), en = st + (+a.dur || 30), stamp = m => a.date.replace(/-/g, "") + "T" + fromMin(m).replace(":", "") + "00";
  /* short link: the site opens the right calendar for the phone (Apple on iPhone, Google elsewhere) */
  const sv = (CFG.services || []).find(s => s.name === String(a.note || "").replace(/ ⚠️.*$/, ""));
  return siteUrl() + "?cal=" + a.date.replace(/-/g, "") + a.time.replace(":", "") + "-" + (en - st) + (sv ? "-" + sv.id : "");
}

/* ---------- availability (same rules as the site) ---------- */
function onVacation(s) { return (CFG.vacations || []).some(v => s >= v.from && s <= (v.to || v.from)); }
function windowEnd() {
  if (CFG.openMode !== "biweekly" || !CFG.openAnchor) { const e = new Date(); e.setDate(e.getDate() + (+CFG.daysAhead || 14) - 1); return ymd(e); }
  const a = parseYmd(CFG.openAnchor), tm = toMin(CFG.openTime || "08:00"); a.setHours(Math.floor(tm / 60), tm % 60, 0, 0);
  const P = 14 * 864e5, k = Math.floor((Date.now() - a.getTime()) / P), last = new Date(a.getTime() + k * P);
  last.setHours(0, 0, 0, 0); last.setDate(last.getDate() + 13); return ymd(last);
}
function slotFree(docs, day, time, dur) {
  const today = ymd(new Date());
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || !/^\d{2}:\d{2}$/.test(time)) return "bad";
  if (day < today || day > windowEnd()) return "closed";
  const h = (CFG.hours || [])[parseYmd(day).getDay()];
  if (!h || h.closed || onVacation(day)) return "closed";
  const t = toMin(time), end = t + dur;
  if (t < toMin(h.open) || end > toMin(h.close)) return "closed";
  if (day === today && t < nowMin() + (+CFG.lead || 0)) return "closed";
  const clash = Object.values(docs).some(a => live(a) && a.date === day && a.time && t < toMin(a.time) + (+a.dur || 0) && end > toMin(a.time));
  return clash ? "taken" : "ok";
}

/* ---------- WhatsApp ---------- */
/* keep what we sent so WhatsApp can ask for it again (otherwise the phone shows "waiting for this message") */
const SENT_FILE = path.join(__dirname, "sent-cache.json");
const SENT = new Map();
function saveSent() { try { fs.writeFileSync(SENT_FILE, JSON.stringify([...SENT], baileys.BufferJSON.replacer)); } catch (_) {} }
try { for (const [k, v] of JSON.parse(fs.readFileSync(SENT_FILE, "utf8"), baileys.BufferJSON.reviver)) SENT.set(k, v); } catch (_) {}
let sentSaveT = null;
function remember(r) {
  if (r && r.key && r.key.id && r.message) {
    SENT.set(r.key.id, r.message); if (SENT.size > 2000) SENT.delete(SENT.keys().next().value);
    clearTimeout(sentSaveT); sentSaveT = setTimeout(saveSent, 2000);
  }
  return r;
}
/* ---------- WhatsApp poll "מגיעים / צריך לבטל" (test phase: sent only by Claude's command box) ---------- */
const POLL_FILE = path.join(__dirname, "polls.json"), POLLS = new Map();
try { for (const [k, v] of JSON.parse(fs.readFileSync(POLL_FILE, "utf8"))) POLLS.set(k, v); } catch (_) {}
const savePolls = () => { try { fs.writeFileSync(POLL_FILE, JSON.stringify([...POLLS].slice(-500))); } catch (_) {} };
const POLL_YES = "מגיעים ✅", POLL_NO = "צריך לבטל ❌";
async function sendPoll(phone, text, meta) {
  const jid = "972" + pLocal(phone).replace(/^0/, "") + "@s.whatsapp.net";
  const r = remember(await sock.sendMessage(jid, { poll: { name: text, values: [POLL_YES, POLL_NO], selectableCount: 1 } }));
  if (r && r.key && r.key.id) { POLLS.set(r.key.id, Object.assign({ phone: pLocal(phone), jid, t: Date.now() }, meta || {})); savePolls(); }
  return r;
}
async function pollVote(id, pollUpdates) {
  const p = POLLS.get(id), msg = SENT.get(id); if (!p || !msg) return;
  const votes = baileys.getAggregateVotesInPollMessage({ message: msg, pollUpdates });
  const pick = (votes.find(v => v.voters && v.voters.length) || {}).name; if (!pick || p.answer === pick) return;
  p.answer = pick; p.at = Date.now(); savePolls();
  log("booking", "סקר" + (p.test ? " (ניסיון)" : "") + ": " + p.phone + " בחר " + pick);
  if (pick === POLL_YES) await waSend(p.jid, { text: "מעולה, נתראה! ✂️" });
  else await waSend(p.jid, { text: p.test ? "זה רק ניסיון 🙂 בפועל התור היה מתבטל עכשיו, והיית מקבל קישור לקביעת תור חדש:\n" + siteUrl() : "התור בוטל. לקביעת תור חדש: " + siteUrl() });
}
/* ---------- "מגיעים / צריך לשנות" links: they open the salon's own site (?r=token&a=yes|change), the site asks the bot ---------- */
const LINK_FILE = path.join(__dirname, "links.json"), LINKS = new Map();
try { for (const [k, v] of JSON.parse(fs.readFileSync(LINK_FILE, "utf8"))) LINKS.set(k, v); } catch (_) {}
const saveLinks = () => { try { for (const [k, v] of LINKS) if (Date.now() - v.t > 7 * 864e5) LINKS.delete(k); fs.writeFileSync(LINK_FILE, JSON.stringify([...LINKS])); } catch (_) {} };
function rsvpLinks(meta) {
  const tok = require("node:crypto").randomBytes(9).toString("base64url");
  LINKS.set(tok, Object.assign({ t: Date.now() }, meta)); saveLinks();
  const b = siteUrl().replace(/[?#].*$/, ""), q = (b.endsWith("/") ? b : b + "/") + "?r=" + tok + "&a=";
  return { ok: q + "yes", change: q + "change" };
}
const RSVP_BLOCK = "\n\n✅ מגיעים? לאישור:\n{ok}\n\n🔄 צריך לשנות? לבחירת תאריך אחר:\n{change}";
async function waSend(jid, content) { const r = remember(await sock.sendMessage(jid, content)); if (r && r.key && content && content.text) chatAdd(jid, "", { id: r.key.id, me: 1, text: content.text, st: 1 }); return r; }
/* ---------- live chat for the admin: conversations of the bot number, kept on this Mac only (never pushed to GitHub) ---------- */
const CHAT_FILE = path.join(__dirname, "chats.json");
let CHATS = {}; try { CHATS = JSON.parse(fs.readFileSync(CHAT_FILE, "utf8")) || {}; } catch (_) {}
let chatSaveT = null;
let chatDirty = false, chatBackupAt = 0, chatRestored = false;
function chatSave() { chatDirty = true; clearTimeout(chatSaveT); chatSaveT = setTimeout(() => { try { fs.writeFileSync(CHAT_FILE, JSON.stringify(CHATS)); } catch (_) {} }, 1500); }
/* backup of the chat history to GitHub (chats.enc.json): gzip + AES-GCM with the same data key as the appointments.
   Every 6 h if something changed. On a new machine with no chats.json, the history is restored from it. */
const CHAT_BAK = "chats.enc.json";
async function chatBackupTick(force) {
  try {
    if (!dataKey) await readStore();
    if (!dataKey) return;
    if (!chatRestored) {
      chatRestored = true;
      if (!Object.keys(CHATS).length) {
        const t = await ghGet(CHAT_BAK);
        if (t) {
          const o = JSON.parse(t), pt = await wc.subtle.decrypt({ name: "AES-GCM", iv: b64d(o.iv) }, dataKey, b64d(o.ct));
          CHATS = JSON.parse(zlib.gunzipSync(Buffer.from(pt)).toString("utf8")) || {}; chatSave(); chatDirty = false; chatBackupAt = Date.now();
          log("chat", "היסטוריית הצ'אט שוחזרה מהגיבוי (" + Object.keys(CHATS).length + " שיחות)"); return;
        }
      }
    }
    if (!force && (!chatDirty || Date.now() - chatBackupAt < 6 * 3600e3)) return;
    if (!Object.keys(CHATS).length) return;
    const iv = wc.getRandomValues(new Uint8Array(12));
    const ct = await wc.subtle.encrypt({ name: "AES-GCM", iv }, dataKey, zlib.gzipSync(Buffer.from(JSON.stringify(CHATS))));
    if (!shas[CHAT_BAK]) await ghGet(CHAT_BAK).catch(() => null);
    await ghPut(CHAT_BAK, JSON.stringify({ v: 1, iv: b64e(iv), ct: b64e(new Uint8Array(ct)) }), "chat backup");
    chatDirty = false; chatBackupAt = Date.now();
    log("chat", "גיבוי היסטוריית הצ'אט נשמר (" + Object.keys(CHATS).length + " שיחות)");
  } catch (e) { log("error", "גיבוי צ'אט: " + e.message); }
}
const phoneOfJid = j => (j && j.endsWith("@s.whatsapp.net")) ? "0" + j.split("@")[0].replace(/^972/, "") : "";
function chatKeyOf(jid, pnJid) {
  const ph = phoneOfJid(pnJid) || phoneOfJid(jid);
  if (ph) { const lidKey = Object.keys(CHATS).find(k => CHATS[k].lid === jid && k !== ph); if (lidKey) { const o = CHATS[lidKey]; delete CHATS[lidKey]; CHATS[ph] = Object.assign(o, CHATS[ph] || {}, { msgs: [...(o.msgs || []), ...((CHATS[ph] && CHATS[ph].msgs) || [])].sort((a, b) => a.t - b.t) }); } return ph; }
  const byLid = Object.keys(CHATS).find(k => CHATS[k].lid === jid); return byLid || jid;
}
function chatAdd(jid, pnJid, m) {
  if (!jid || jid.endsWith("@g.us") || jid === "status@broadcast") return;
  const k = chatKeyOf(jid, pnJid), c = CHATS[k] || (CHATS[k] = { msgs: [], unread: 0 });
  if (jid.endsWith("@lid")) c.lid = jid; else c.jid = jid;
  if (pnJid && pnJid.endsWith("@s.whatsapp.net")) c.jid = pnJid;
  if (m.name && !m.me) c.name = m.name;
  if (m.id && c.msgs.some(x => x.id === m.id)) return;
  c.msgs.push({ id: m.id || "", t: m.t || Date.now(), me: m.me ? 1 : 0, text: String(m.text || "").slice(0, 4000), st: m.st || 0 });
  if (c.msgs.length > 300) c.msgs = c.msgs.slice(-300);
  if (!m.me) c.unread = (c.unread || 0) + 1;
  c.t = Date.now();
  const keys = Object.keys(CHATS); if (keys.length > 400) { keys.sort((a, b) => (CHATS[a].t || 0) - (CHATS[b].t || 0)); delete CHATS[keys[0]]; }
  chatSave();
}
function chatStatus(id, st) { for (const k in CHATS) { const m = CHATS[k].msgs.find(x => x.id === id); if (m) { if (st > (m.st || 0)) { m.st = st; chatSave(); } return; } } }
function msgText(msg) {
  if (!msg) return "";
  const x = msg.ephemeralMessage ? msg.ephemeralMessage.message : msg.viewOnceMessage ? msg.viewOnceMessage.message : msg;
  if (!x) return "";
  if (x.conversation) return x.conversation;
  if (x.extendedTextMessage) return x.extendedTextMessage.text || "";
  if (x.imageMessage) return "📷 תמונה" + (x.imageMessage.caption ? ": " + x.imageMessage.caption : "");
  if (x.videoMessage) return "🎬 סרטון" + (x.videoMessage.caption ? ": " + x.videoMessage.caption : "");
  if (x.audioMessage) return "🎤 הודעה קולית";
  if (x.stickerMessage) return "סטיקר";
  if (x.documentMessage) return "📄 קובץ" + (x.documentMessage.fileName ? ": " + x.documentMessage.fileName : "");
  if (x.locationMessage) return "📍 מיקום";
  if (x.contactMessage) return "👤 איש קשר";
  if (x.buttonsResponseMessage) return x.buttonsResponseMessage.selectedDisplayText || "";
  return "";
}
const retryCounter = new Map();
const msgRetryCounterCache = { get: k => retryCounter.get(k), set: (k, v) => { retryCounter.set(k, v); if (retryCounter.size > 5000) retryCounter.delete(retryCounter.keys().next().value); return true; }, del: k => retryCounter.delete(k), flushAll: () => retryCounter.clear() };
let sock = null, waState = "starting", lastQr = null, me = null, pairCode = null, pairAsked = false;
const repliedAt = new Map();
async function startWA() {
  const { state, saveCreds } = await useMultiFileAuthState(AUTH_DIR);
  /* the real current WhatsApp Web version first (an outdated one makes WhatsApp refuse the connection: code 405) */
  let version; try { const w = fetchLatestWaWebVersion ? await fetchLatestWaWebVersion({ timeout: 10000 }) : null; if (w && w.isLatest) version = w.version; } catch (_) {}
  if (!version) { try { version = (await fetchLatestBaileysVersion()).version; } catch (_) {} }
  if (version) log("wa", "גרסת וואטסאפ: " + version.join("."));
  const silent = pino({ level: "silent" });
  sock = makeWASocket({
    auth: { creds: state.creds, keys: makeCacheableSignalKeyStore(state.keys, silent) },
    version, logger: silent, browser: Browsers.macOS("Chrome"), markOnlineOnConnect: false,
    msgRetryCounterCache,
    getMessage: async key => SENT.get(key.id) || undefined
  });
  sock.ev.on("creds.update", saveCreds);
  sock.ev.on("messages.update", ups => { for (const u of ups) { const v = u.key && u.key.fromMe && DLV.get(u.key.id), st = u.update && u.update.status;
    if (v && typeof st === "number" && st > v.st) { v.st = st; dlvDirty = true; }
    if (u.key && u.key.fromMe && typeof st === "number") chatStatus(u.key.id, st);
    if (u.update && u.update.pollUpdates && u.key && POLLS.has(u.key.id)) pollVote(u.key.id, u.update.pollUpdates).catch(e => log("error", "סקר: " + e.message)); } });
  sock.ev.on("connection.update", u => {
    if (u.qr) {
      lastQr = u.qr; waState = "qr";
      if (BOT_PHONE && !pairAsked) {
        pairAsked = true;
        sock.requestPairingCode(BOT_PHONE).then(c => {
          pairCode = String(c).replace(/(.{4})(.{4})/, "$1-$2");
          console.log("\n======================================\n  קוד חיבור לוואטסאפ:  " + pairCode + "\n======================================");
          console.log("בטלפון של מספר הבוט: וואטסאפ > הגדרות > מכשירים מקושרים > קישור מכשיר > קישור עם מספר טלפון במקום, והקלד את הקוד.");
          log("wa", "קוד חיבור: " + pairCode);
        }).catch(e => { log("error", "קוד חיבור נכשל: " + e.message + " (אפשר לסרוק QR)"); });
      }
      if (!BOT_PHONE) { console.log("\nסרוק את הקוד עם הוואטסאפ של מספר הבוט (מכשירים מקושרים):"); qrTerm.generate(u.qr, { small: true }); }
    }
    if (u.connection === "open") { waState = "open"; lastQr = null; pairCode = null; me = sock.user && sock.user.id ? sock.user.id.split(":")[0].split("@")[0] : null; log("wa", "מחובר לוואטסאפ" + (me ? " (" + me + ")" : "")); statusOpen(); }
    if (u.connection === "close") {
      const code = u.lastDisconnect && u.lastDisconnect.error && u.lastDisconnect.error.output ? u.lastDisconnect.error.output.statusCode : 0;
      if (code === DisconnectReason.loggedOut) {
        waState = "loggedout"; log("wa", "הבוט נותק מהוואטסאפ. צריך לסרוק QR מחדש.");
        fs.rmSync(AUTH_DIR, { recursive: true, force: true }); pairAsked = false; pairCode = null; setTimeout(startWA, 2000);
      } else {
        waState = "reconnecting"; pairAsked = false; log("wa", "החיבור נסגר, קוד " + code + (u.lastDisconnect && u.lastDisconnect.error ? " · " + String(u.lastDisconnect.error.message || "").slice(0, 80) : "") + " · מתחבר שוב…"); if (wasOpenOnce) droppedAt = droppedAt || Date.now();
        if (sock && sock.authState && !sock.authState.creds.registered) fs.rmSync(AUTH_DIR, { recursive: true, force: true });
        setTimeout(startWA, 3000);
      }
    }
  });
  sock.ev.on("messages.upsert", async ({ messages, type }) => {
    for (const m of messages) {
      try {
        const cj = m.key.remoteJid || "";
        if (cj && !cj.endsWith("@g.us") && cj !== "status@broadcast" && !(m.message && (m.message.protocolMessage || m.message.reactionMessage))) {
          const cpn = cj.endsWith("@s.whatsapp.net") ? cj : (m.key.senderPn || m.key.remoteJidAlt || m.key.participantPn || "");
          const t = (+m.messageTimestamp || 0) * 1000 || Date.now();
          if (m.key.fromMe) { if (m.message && !SENT.has(m.key.id)) { const tx = msgText(m.message); if (tx) chatAdd(cj, cpn, { id: m.key.id, me: 1, text: tx, t, st: 2 }); } }
          else if (m.message) { const tx = msgText(m.message); if (tx) chatAdd(cj, cpn, { id: m.key.id, text: tx, t, name: m.pushName || "" }); }
          else if (m.messageStubType) chatAdd(cj, cpn, { id: m.key.id, text: "⚠️ הודעה שלא הצלחנו לקרוא (בקשו מהלקוח לשלוח שוב)", t, name: m.pushName || "" });
        }
      } catch (e) { log("error", "שמירת צ'אט: " + e.message); }
    }
    if (type !== "notify") return;
    for (const m of messages) {
      try {
        if (!m.message || m.key.fromMe || m.message.pollUpdateMessage) continue; // a poll vote is handled in messages.update
        let jid = m.key.remoteJid || "";
        if (jid.endsWith("@g.us") || jid === "status@broadcast") continue; // no groups / status
        const pnJid = jid.endsWith("@s.whatsapp.net") ? jid : (m.key.senderPn || m.key.remoteJidAlt || m.key.participantPn || "");
        const text = (m.message.conversation || (m.message.extendedTextMessage && m.message.extendedTextMessage.text) || "").trim();
        if (await adminChat(jid, pnJid, text)) continue;
        if (/^(ביטול|לבטל|בטל|בטלו|אני רוצה לבטל|cancel)(?=$|[\s.!?,])/i.test(text)) { await clientCancel(jid, pnJid); continue; }
        if (/^(הסר|הסירו|להסיר|הסרה|stop|תפסיקו|תפסיק)(?=$|[\s.!?,])/i.test(text)) { await clientOptOut(jid, pnJid); continue; }
        if (/^(כן|בטח|אשמח|yes)(?=$|[\s.!?,]|\p{Extended_Pictographic})/iu.test(text) && await clientConsent(jid, pnJid)) continue;
        if (!pnJid && !jid.endsWith("@lid")) continue;
        const pick = menuPick(text);
        if (pick) { repliedAt.set(jid, Date.now()); await menuAnswer(jid, pnJid, pick, m.pushName || ""); continue; }
        const last = repliedAt.get(jid) || 0;
        if (Date.now() - last < 24 * 3600e3) continue; // answer each person at most once a day
        repliedAt.set(jid, Date.now());
        await waSend(jid, { text: menuText(m.pushName || "") });
      } catch (e) { log("error", "תשובה אוטומטית נכשלה: " + e.message); }
    }
  });
}
/* at 09:00, tell the admins who got the evening reminder and has not confirmed for today (nothing is cancelled automatically) */
let unconfBusy = false;
async function unconfirmedTick() {
  if (unconfBusy || waState !== "open") return;
  const nowD = new Date(), h = nowD.getHours(); if (h < 9 || h >= 20) return;
  unconfBusy = true;
  try {
    const docs = await readStore(), today = ymd(nowD), now = Date.now();
    const list = Object.entries(docs).filter(([, a]) => live(a) && a.kind === "appt" && a.date === today && a.eveReminded && !a.confirmed && !a.unconfAlerted && a.time
      && parseYmd(a.date).getTime() + toMin(a.time) * 60e3 > now).sort((x, y) => x[1].time.localeCompare(y[1].time));
    if (!list.length) return;
    const msg = "⏳ עוד לא אישרו הגעה להיום:\n" + list.map(([, a]) => "• " + a.time + " · " + (a.name || "לקוח") + " · " + pLocal(a.phone)).join("\n") + "\n\nהתורים לא בוטלו. אפשר להתקשר אליהם או לפנות את התור בניהול.";
    for (const ph of adminPhones()) await sendWA(ph, msg).catch(e => log("error", "התראת אישורים נכשלה: " + e.message));
    await changeStore(d => { list.forEach(([id]) => { if (d[id]) d[id].unconfAlerted = true; }); return d; }, "unconfirmed alert sent");
    log("reminder", "התראה למנהלים: " + list.length + " לא אישרו הגעה");
  } catch (e) { log("error", "התראת אישורים: " + e.message); }
  finally { unconfBusy = false; }
}
/* ask for a review N minutes after the appointment ends (once, only if he has not reviewed yet) */
let rvAskBusy = false;
async function reviewAskTick() {
  if (rvAskBusy || waState !== "open") return;
  const st = botSet(); if (!st.reviewAsk) return;
  const h = new Date().getHours(); if (h < 9 || h >= 21) return;
  rvAskBusy = true;
  try {
    const docs = await readStore(), now = Date.now(), wait = (+st.reviewAskMin || 30) * 60e3;
    const due = Object.entries(docs).filter(([, a]) => {
      if (!live(a) || a.kind !== "appt" || !a.phone || a.reviewAsked || !a.date || !a.time) return false;
      const end = parseYmd(a.date).getTime() + (toMin(a.time) + (+a.dur || 30)) * 60e3;
      if (now < end + wait || now > end + 6 * 3600e3) return false; // only fresh visits
      const meta = docs["c" + pLocal(a.phone)] || {};
      return !meta.reviewId && !meta.optOut && (meta.reviewAsks || 0) < 2 && (!meta.reviewAskedAt || now - meta.reviewAskedAt > 60 * 864e5);
    });
    if (!due.length) return;
    CFG = await readConfig();
    const texts = st.reviewTexts && st.reviewTexts.length ? st.reviewTexts : DEFAULT_BOT.reviewTexts, done = [];
    const seenPh = new Set(), skipped = [];
    for (const [id, a] of due) {
      if (seenPh.has(pLocal(a.phone))) { skipped.push(id); continue; } seenPh.add(pLocal(a.phone));
      const first = String(a.name || "").trim().split(" ")[0];
      const msg = reviewMsg(st, texts, a, first, !!(docs["c" + pLocal(a.phone)] || {}).marketingOk);
      try { await sendWA(a.phone, msg); log("review", "בקשת ביקורת נשלחה ל-" + (a.name || a.phone)); } catch (e) { if (e.code !== "nowa") { log("error", "בקשת ביקורת נכשלה: " + e.message); continue; } }
      done.push(id);
    }
    if (done.length || skipped.length) await changeStore(d => { skipped.forEach(id => { if (d[id]) d[id].reviewAsked = true; }); done.forEach(id => { if (!d[id]) return; d[id].reviewAsked = true; const ck = "c" + pLocal(d[id].phone);
      d[ck] = Object.assign({ kind: "client", phone: pLocal(d[id].phone) }, d[ck] || {}); d[ck].reviewAskedAt = Date.now(); if (!d[ck].marketingOk) d[ck].consentAskedAt = Date.now(); d[ck].reviewAsks = (d[ck].reviewAsks || 0) + 1; }); return d; }, "review requests sent");
  } catch (e) { log("error", "בקשות ביקורת: " + e.message); }
  finally { rvAskBusy = false; }
}

/* client replies "כן" to the consent question in the review request: allow come-back messages */
async function clientConsent(jid, pnJid) {
  const phone = pnJid ? "0" + pnJid.split("@")[0].replace(/^972/, "") : "";
  if (!phoneOk(phone)) return false;
  try {
    const meta = (await readStore())["c" + phone] || {};
    if (meta.marketingOk || meta.optOut || !meta.consentAskedAt || Date.now() - meta.consentAskedAt > 30 * 864e5) return false;
    await changeStore(d => { d["c" + phone] = Object.assign({ kind: "client", phone }, d["c" + phone] || {}, { marketingOk: true, marketingAt: Date.now(), marketingVia: "whatsapp" }); return d; }, "client consent (whatsapp)");
    await waSend(jid, { text: "מעולה 🙌 אזכיר לך כשיגיע הזמן לתספורת הבאה 💈\nלהסרה בכל רגע השיבו *הסר*" }).catch(() => {});
    log("winback", phone + " אישר לקבל תזכורת לתספורת הבאה");
    return true;
  } catch (e) { log("error", "אישור הודעות נכשל: " + e.message); return false; }
}

/* ---------- owner menu on WhatsApp: the salon owner writes to the bot and manages the calendar by numbers (no AI) ---------- */
const ADM = new Map(); // jid -> { step, data, t }
const ADMIN_MENU = "1️⃣ התורים של היום\n2️⃣ התורים של מחר\n3️⃣ לחסום שעות (הפסקה)\n4️⃣ חופשה / יום סגור\n5️⃣ לבטל חסימה או חופשה";
function admDate(t) {
  const x = String(t || "").trim(), d = new Date(); d.setHours(12, 0, 0, 0);
  if (/^היום$/.test(x)) return ymd(d);
  if (/^מחר$/.test(x)) { d.setDate(d.getDate() + 1); return ymd(d); }
  if (/^מחרתיים$/.test(x)) { d.setDate(d.getDate() + 2); return ymd(d); }
  const m = /^(\d{1,2})[./-](\d{1,2})(?:[./-](\d{2,4}))?$/.exec(x); if (!m) return "";
  let y = m[3] ? +m[3] : d.getFullYear(); if (y < 100) y += 2000;
  const r = new Date(y, +m[2] - 1, +m[1], 12); if (r.getMonth() !== +m[2] - 1) return "";
  if (!m[3] && r < new Date(d.getTime() - 864e5)) r.setFullYear(y + 1);
  return ymd(r);
}
function admTime(t) {
  const m = /^(\d{1,2})(?:[:.]?(\d{2}))?$/.exec(String(t || "").trim()); if (!m || +m[1] > 23 || +(m[2] || 0) > 59) return "";
  return String(+m[1]).padStart(2, "0") + ":" + (m[2] || "00");
}
const admDay = s => dateLong(s);
async function admList(date) {
  const docs = await readStore();
  const l = Object.values(docs).filter(a => live(a) && (a.kind === "appt" || a.kind === "block") && a.date === date).sort((x, y) => x.time.localeCompare(y.time));
  if (!l.length) return "אין תורים ב" + admDay(date) + " 🙂";
  return "🗓 " + admDay(date) + "\n" + l.map(a => (a.kind === "block" ? "⛔ " + a.time + "–" + fromMin(toMin(a.time) + (+a.dur || 30)) + " " + (a.note || "חסום") : "• " + a.time + " · " + (a.name || "לקוח") + (a.note ? " · " + a.note : "") + (a.confirmed ? " ✅" : ""))).join("\n");
}
async function adminChat(jid, pnJid, text) {
  const phone = pnJid ? "0" + pnJid.split("@")[0].replace(/^972/, "") : "";
  if (!phoneOk(phone) || !adminPhones().concat(devPhones()).includes(phone)) return false;
  CFG = await readConfig();
  const say = t => waSend(jid, { text: t }), t = String(text || "").trim(), st = ADM.get(jid);
  const menu = () => { ADM.set(jid, { step: "menu", data: {}, t: Date.now() }); return say("👋 תפריט מנהל · " + ((CFG.biz && CFG.biz.name) || "") + "\n\n" + ADMIN_MENU + "\n\nשלחו מספר 👆\n0 = חזרה לתפריט · יציאה = סיום"); };
  if (!t) return false;
  if (st && Date.now() - st.t > 15 * 60e3) ADM.delete(jid);
  let cur = ADM.get(jid);
  if (/^(ניהול|מנהל|admin)$/i.test(t)) {
    if (CFG.plan === "base" && !devPhones().includes(phone)) { await say("תפריט המנהל בוואטסאפ זמין במסלול פרו 🙂\nלשדרוג כתבו לשלמה: 053-667-0760\nבינתיים אפשר לחסום שעות ולסגור חופשה מהפאנל באתר."); return true; }
    await menu(); return true;
  }
  if (!cur) return false; // not in the owner menu: the message goes through the normal client flow
  if (/^(יציאה|סיום)$/.test(t)) { ADM.delete(jid); await say("👋 יצאת מתפריט המנהל. לחזרה שלחו *ניהול*"); return true; }
  if (/^(0|תפריט|ביטול)$/.test(t)) { await menu(); return true; }
  if (cur.step === "menu") { if (!/^[1-5]$/.test(t)) { await menu(); return true; } cur = null; }
  const next = (step, data, q) => { ADM.set(jid, { step, data: data || {}, t: Date.now() }); return say(q); };
  try {
    if (!cur) {
      if (t === "1" || t === "2") { const d = new Date(); if (t === "2") d.setDate(d.getDate() + 1); ADM.set(jid, { step: "menu", data: {}, t: Date.now() }); await say(await admList(ymd(d)) + "\n\nלתפריט שלחו 0"); return true; }
      if (t === "3") { await next("bDay", {}, "⛔ חסימת שעות\nלאיזה יום? (היום / מחר / תאריך כמו 15/12)"); return true; }
      if (t === "4") { await next("vFrom", {}, "🌴 חופשה / יום סגור\nמאיזה תאריך? (היום / מחר / 15/12)"); return true; }
      if (t === "5") {
        const docs = await readStore(), today = ymd(new Date()), items = [];
        Object.entries(docs).filter(([, a]) => live(a) && a.kind === "block" && a.date >= today).sort((x, y) => (x[1].date + x[1].time).localeCompare(y[1].date + y[1].time))
          .forEach(([id, a]) => items.push({ kind: "block", id, label: "⛔ " + admDay(a.date) + " " + a.time + "–" + fromMin(toMin(a.time) + (+a.dur || 30)) }));
        (CFG.vacations || []).forEach((v, i) => { if ((v.to || v.from) >= today) items.push({ kind: "vac", i, from: v.from, label: "🌴 " + admDay(v.from) + (v.to && v.to !== v.from ? " עד " + admDay(v.to) : "") }); });
        if (!items.length) { ADM.set(jid, { step: "menu", data: {}, t: Date.now() }); await say("אין חסימות או חופשות קרובות.\n\nלתפריט שלחו 0"); return true; }
        await next("delPick", { items: items.slice(0, 8) }, "מה לבטל?\n" + items.slice(0, 8).map((x, i) => KEYCAP[i + 1] + " " + x.label).join("\n") + "\n\nשלחו מספר");
        return true;
      }
    }
    const D = cur.data;
    if (cur.step === "bDay") { const d = admDate(t); if (!d) { await say("לא הבנתי את התאריך 🙏 כתבו היום / מחר / 15/12"); return true; } await next("bFrom", { date: d }, "מאיזו שעה? (למשל 13:00)"); return true; }
    if (cur.step === "bFrom") { const h = admTime(t); if (!h) { await say("כתבו שעה כמו 13:00"); return true; } await next("bTo", Object.assign(D, { from: h }), "עד איזו שעה?"); return true; }
    if (cur.step === "bTo") {
      const h = admTime(t); if (!h || toMin(h) <= toMin(D.from)) { await say("כתבו שעת סיום אחרי " + D.from + " (למשל 14:00)"); return true; }
      D.to = h; const docs = await readStore();
      const clash = Object.values(docs).filter(a => live(a) && a.kind === "appt" && a.date === D.date && toMin(a.time) < toMin(D.to) && toMin(a.time) + (+a.dur || 30) > toMin(D.from));
      await next("bOk", D, "לחסום ב" + admDay(D.date) + " בין " + D.from + " ל-" + D.to + "?" + (clash.length ? "\n⚠️ יש תורים בזמן הזה (הם לא יבוטלו):\n" + clash.map(a => "• " + a.time + " " + (a.name || "")).join("\n") : "") + "\n\nהשיבו *כן* לאישור");
      return true;
    }
    if (cur.step === "bOk") {
      if (!/^(כן|אישור|ok|👍)/i.test(t)) { await menu(); return true; }
      const id = "w" + Date.now().toString(36);
      await changeStore(d => { d[id] = { kind: "block", date: D.date, time: D.from, dur: toMin(D.to) - toMin(D.from), name: "", phone: "", note: "הפסקה", created: Date.now(), by: "whatsapp" }; return d; }, "owner blocked time (whatsapp)");
      ADM.set(jid, { step: "menu", data: {}, t: Date.now() }); log("booking", "חסימה מוואטסאפ: " + D.date + " " + D.from + "–" + D.to);
      await say("✅ נחסם: " + admDay(D.date) + " " + D.from + "–" + D.to + "\nהלקוחות לא יוכלו לקבוע בזמן הזה.\n\nלתפריט שלחו 0"); return true;
    }
    if (cur.step === "vFrom") { const d = admDate(t); if (!d) { await say("לא הבנתי את התאריך 🙏 כתבו היום / מחר / 15/12"); return true; } await next("vTo", { from: d }, "עד איזה תאריך? (אותו יום = שלחו *אותו יום*)"); return true; }
    if (cur.step === "vTo") {
      const d = /^אותו יום$/.test(t) ? D.from : admDate(t); if (!d || d < D.from) { await say("כתבו תאריך סיום, למשל 20/12, או *אותו יום*"); return true; }
      D.to = d; const docs = await readStore();
      const n = Object.values(docs).filter(a => live(a) && a.kind === "appt" && a.date >= D.from && a.date <= D.to).length;
      await next("vOk", D, "לסגור את היומן " + (D.to === D.from ? "ב" + admDay(D.from) : "מ" + admDay(D.from) + " עד " + admDay(D.to)) + "?" + (n ? "\n⚠️ יש " + n + " תורים בימים האלה (הם לא יבוטלו, כדאי לטפל בהם)" : "") + "\n\nהשיבו *כן* לאישור");
      return true;
    }
    if (cur.step === "vOk") {
      if (!/^(כן|אישור|ok|👍)/i.test(t)) { await menu(); return true; }
      await updateFile("config.json", readConfig, writeConfig, c => { c.vacations = (c.vacations || []).concat([{ from: D.from, to: D.to, note: "" }]); return c; }, "owner vacation (whatsapp)");
      ADM.set(jid, { step: "menu", data: {}, t: Date.now() }); log("booking", "חופשה מוואטסאפ: " + D.from + "–" + D.to);
      await say("✅ היומן סגור " + (D.to === D.from ? "ב" + admDay(D.from) : "מ" + admDay(D.from) + " עד " + admDay(D.to)) + " 🌴\n\nלתפריט שלחו 0"); return true;
    }
    if (cur.step === "delPick") {
      const x = D.items[+t - 1]; if (!x) { await say("שלחו מספר מהרשימה"); return true; }
      await next("delOk", { x }, "לבטל: " + x.label + "?\nהשיבו *כן* לאישור"); return true;
    }
    if (cur.step === "delOk") {
      if (!/^(כן|אישור|ok|👍)/i.test(t)) { await menu(); return true; }
      const x = D.x;
      if (x.kind === "block") await changeStore(d => { if (!d[x.id]) return null; delete d[x.id]; return d; }, "owner removed block (whatsapp)");
      else await updateFile("config.json", readConfig, writeConfig, c => { const before = (c.vacations || []).length; c.vacations = (c.vacations || []).filter(v => v.from !== x.from); return c.vacations.length === before ? null : c; }, "owner removed vacation (whatsapp)");
      ADM.set(jid, { step: "menu", data: {}, t: Date.now() }); await say("✅ בוטל: " + x.label + "\n\nלתפריט שלחו 0"); return true;
    }
  } catch (e) { log("error", "תפריט מנהל: " + e.message); ADM.delete(jid); await say("משהו השתבש 🙏 נסו שוב (0 לתפריט)"); return true; }
  await menu(); return true;
}

/* ---------- numbered menu: any message gets the menu (once a day), the client answers with a number ---------- */
const MENU = ["מתי התור שלי", "להזיז תור", "לבטל תור", "כתובת והגעה", "שעות פתיחה", "מחירים", "לקבוע תור", "לדבר עם העסק"];
const KEYCAP = ["0️⃣", "1️⃣", "2️⃣", "3️⃣", "4️⃣", "5️⃣", "6️⃣", "7️⃣", "8️⃣"];
function menuText(push) {
  const first = String(push || "").trim().split(" ")[0], biz = (CFG.biz && CFG.biz.name) || "המספרה";
  return "היי" + (first && /^[\p{L}'"-]{2,20}$/u.test(first) ? " " + first : "") + " 👋 כאן הבוט של " + biz + ". במה אפשר לעזור?\n\n"
    + MENU.map((t, i) => KEYCAP[i + 1] + " " + (i === 7 ? "לדבר עם " + biz : t)).join("\n") + "\n\nשלחו את המספר של מה שאתם צריכים 👆";
}
function menuPick(text) {
  const t = String(text || "").replace(/\uFE0F|\u20E3/g, "").trim();
  if (/^[0-8]$/.test(t)) return t === "0" ? "menu" : +t;
  if (/^(תפריט|menu|אפשרויות|עזרה)$/i.test(t)) return "menu";
  if (/^(מחירים|מחיר|מחירון|כמה עולה)/.test(t)) return 6;
  if (/^(שעות|שעות פתיחה|מתי פתוח)/.test(t)) return 5;
  if (/^(כתובת|איפה|מיקום)/.test(t)) return 4;
  return 0;
}
async function menuAnswer(jid, pnJid, pick, push) {
  CFG = await readConfig();
  const biz = (CFG.biz && CFG.biz.name) || "המספרה", back = "\n\nלתפריט שלחו 0";
  const phone = pnJid ? "0" + pnJid.split("@")[0].replace(/^972/, "") : "";
  const say = t => waSend(jid, { text: t });
  if (pick === "menu") return say(menuText(push));
  const next = async () => {
    if (!phoneOk(phone)) return null;
    const docs = await readStore(), now = Date.now();
    return Object.entries(docs).filter(([, a]) => live(a) && a.kind === "appt" && pLocal(a.phone) === phone && a.date && a.time && parseYmd(a.date).getTime() + toMin(a.time) * 60e3 > now)
      .sort((x, y) => (x[1].date + x[1].time).localeCompare(y[1].date + y[1].time));
  };
  if (pick === 1 || pick === 2 || pick === 3) {
    const list = await next();
    if (!list || !list.length) return say("לא מצאתי תור קרוב על המספר הזה.\n✂️ לקביעת תור: " + siteUrl() + back);
    const [id, a] = list[0], when = "🗓 " + dateLong(a.date) + " בשעה " + a.time + (a.note ? "\n💈 " + a.note : "");
    if (pick === 1) return say((list.length > 1 ? "התורים הקרובים שלך:\n" + list.map(([, x]) => "🗓 " + dateLong(x.date) + " בשעה " + x.time).join("\n") : "התור הקרוב שלך:\n" + when) + "\n📍 " + ((CFG.biz && CFG.biz.area) || "") + back);
    if (pick === 2) return say("להזזת התור:\n" + when + "\n\n🔄 לבחירת יום ושעה חדשים:\n" + rsvpLinks({ id, phone }).change + back);
    return say("לביטול התור:\n" + when + "\n\n❌ השיבו *ביטול* והתור יבוטל" + back);
  }
  if (pick === 4) { const ar = (CFG.biz && CFG.biz.area) || ""; return say("📍 " + ar + "\n🚗 ניווט בוויז: https://waze.com/ul?q=" + encodeURIComponent(ar) + "&navigate=yes" + back); }
  if (pick === 5) return say("🕐 שעות פתיחה:\n" + (CFG.hours || []).map((h, i) => "יום " + WD[i] + ": " + (h.closed ? "סגור" : h.open + "–" + h.close)).join("\n") + back);
  if (pick === 6) return say("💈 מחירים:\n" + (CFG.services || []).map(v => "• " + v.name + " · " + v.price + " ₪").join("\n") + ((CFG.addons || []).length ? "\n\nתוספות:\n" + CFG.addons.map(v => "• " + v.name + " · " + v.price + " ₪").join("\n") : "") + "\n\n✂️ לקביעת תור: " + siteUrl() + back);
  if (pick === 7) return say("✂️ קובעים תור כאן, לוקח 30 שניות:\n" + siteUrl() + back);
  if (pick === 8) {
    for (const ph of adminPhones()) await sendWA(ph, "💬 " + (push || "לקוח") + (phoneOk(phone) ? " · " + phone : "") + " ביקש לדבר איתך דרך הבוט").catch(() => {});
    return say("העברתי ל" + biz + " שביקשת לדבר, הוא יחזור אליך בהקדם 🙏\n📞 אפשר גם לכתוב ישירות: " + (CFG.wa || "") + back);
  }
}

/* client replies "הסר": no more come-back messages */
async function clientOptOut(jid, pnJid) {
  const phone = pnJid ? "0" + pnJid.split("@")[0].replace(/^972/, "") : "";
  if (!phoneOk(phone)) return;
  try {
    await changeStore(d => { d["c" + phone] = Object.assign({ kind: "client", phone }, d["c" + phone] || {}, { optOut: true, optOutAt: Date.now() }); return d; }, "client opted out");
    await waSend(jid, { text: "הוסרת מרשימת ההודעות ✅ תמיד אפשר לקבוע תור כאן: " + siteUrl() }).catch(() => {});
    log("winback", phone + " ביקש להסיר מההודעות");
  } catch (e) { log("error", "הסרה נכשלה: " + e.message); }
}

/* ---------- come-back messages: clients who have not come for N days and have nothing booked ---------- */
let wbDay = "", wbCount = 0, wbLast = 0, wbBusy = false;
/* evening before the booking window opens: remind the admins to add vacations / hour changes (admins only, never clients) */
let orBusy = false;
async function openRemindTick() {
  if (orBusy || waState !== "open") return;
  const st = botSet();
  if (CFG.openMode !== "biweekly" || !CFG.openAnchor) return;
  const test = !!CFG.openRemindTest;
  if (!st.openRemind && !test) return;
  const a = parseYmd(CFG.openAnchor), tm = toMin(CFG.openTime || "08:00"); a.setHours(Math.floor(tm / 60), tm % 60, 0, 0);
  const P = 14 * 864e5, next = new Date(a.getTime() + (Math.floor((Date.now() - a.getTime()) / P) + 1) * P);
  const remindAt = new Date(next); remindAt.setDate(remindAt.getDate() - 1); remindAt.setHours(+st.openRemindHour || 20, 0, 0, 0);
  const key = ymd(next), now = Date.now();
  if (!test && (now < remindAt.getTime() || now >= next.getTime() || CFG.openRemindSent === key)) return;
  orBusy = true;
  try {
    let fresh = false;
    if (test) await updateFile("config.json", readConfig, writeConfig, c => { if (!c.openRemindTest) return null; fresh = true; delete c.openRemindTest; return c; }, "open-window reminder test");
    else await updateFile("config.json", readConfig, writeConfig, c => { if (c.openRemindSent === key) return null; fresh = true; c.openRemindSent = key; return c; }, "open-window reminder");
    CFG = await readConfig();
    if (!fresh) return;
    const end = new Date(next); end.setDate(end.getDate() + 13);
    const sh = d => d.getDate() + "." + (d.getMonth() + 1);
    const text = (test ? "🧪 בדיקה\n\n" : "") + fill(st.openRemindText, vars({}, { openDay: "יום " + WD[next.getDay()] + " " + sh(next), openTime: CFG.openTime || "08:00", from: sh(next), to: sh(end) }));
    for (const ph of adminPhones()) { await sendWA(ph, text); await new Promise(r => setTimeout(r, 1500)); }
    log("openRemind", "תזכורת פתיחת יומן נשלחה למנהלים (" + key + ")");
  } catch (e) { log("error", "תזכורת פתיחת יומן: " + e.message); } finally { orBusy = false; }
}

function reviewMsg(st, texts, a, first, mk = true) {
  const ig = String(CFG.igHandle || "").replace(/^@/, "").trim();
  return fill(texts[randomInt(0, texts.length)] + (mk ? st.reviewNext || "" : (st.consentAsk || DEFAULT_BOT.consentAsk)) + (ig && st.reviewFooter ? st.reviewFooter : ""), vars(a, { first, ig, review: siteUrl() + "#review" })).replace(/^\s*,\s*/, "").replace(/ {2,}/g, " ").replace(/ +(?=[,!])/g, "");
}
/* test: the review request (as clients get it) to each admin, requested by config.reviewTest */
/* test: every message a client can receive, sent one by one (20 s apart) to the number in config.testAll */
async function testAllMessages(to) {
  const st = botSet(), d = new Date(); d.setDate(d.getDate() + 1);
  const a = { name: "שלמה", phone: to, date: ymd(d), time: "18:00", note: "תספורת גבר", price: 70 };
  const pick = (arr, def) => (arr && arr.length ? arr : def)[0];
  const clean = t => t.replace(/^\s*,\s*/, "").replace(/ {2,}/g, " ").replace(/ +(?=[,!])/g, "");
  const list = [
    ["קוד אימות (בקביעת תור באתר)", fill(st.otp, vars(a, { code: "4827" }))],
    ["אישור תור", fill(st.confirm, vars(a))],
    ["תזכורת ערב לפני (20:00)", fill(st.eveReminder, vars(a))],
    ["תזכורת שעה לפני (רק אם לא נשלחה תזכורת ערב)", fill(st.reminder, vars(a))],
    ["בקשת ביקורת – לקוח שהסכים לעדכונים", reviewMsg(st, pick(st.reviewTexts, DEFAULT_BOT.reviewTexts) ? [pick(st.reviewTexts, DEFAULT_BOT.reviewTexts)] : DEFAULT_BOT.reviewTexts, a, "שלמה", true)],
    ["בקשת ביקורת – לקוח שלא הסכים", reviewMsg(st, [pick(st.reviewTexts, DEFAULT_BOT.reviewTexts)], a, "שלמה", false)],
    ["אישור ביטול (הלקוח ביטל)", fill(st.cancelOk, vars(a))],
    ["ביטול ע״י אריאל", fill(st.cancel, vars(a))],
    ["הודעת חזרה אחרי 14 יום (רק למי שהסכים)", "פרסומת\n" + clean(fill(pick(st.winbackTexts, DEFAULT_BOT.winbackTexts) + (st.winbackFooter || ""), vars(a, { first: "שלמה" })))],
    ["תשובה אוטומטית כשלקוח כותב לבוט", fill(st.autoReply, vars(a))],
  ];
  for (let i = 0; i < list.length; i++) {
    const [title, body] = list[i];
    await sendWA(to, "🧪 בדיקה " + (i + 1) + "/" + list.length + " – " + title + "\n\n" + body).catch(e => log("error", "בדיקה נכשלה: " + e.message));
    if (i < list.length - 1) await new Promise(r => setTimeout(r, 20000));
  }
  log("test", "נשלחו כל הודעות הבדיקה ל-" + to);
}
async function reviewTest() {
  const st = botSet(), texts = st.reviewTexts && st.reviewTexts.length ? st.reviewTexts : DEFAULT_BOT.reviewTexts;
  for (const ph of devPhones()) {
    await sendWA(ph, "🧪 בדיקה – כך הלקוח יקבל את בקשת הביקורת:\n\n" + reviewMsg(st, texts, {}, "אריאל")).catch(e => log("error", "בדיקה ל-" + ph + " נכשלה: " + e.message));
    await new Promise(r => setTimeout(r, 4000));
  }
  log("review", "נשלחה בדיקת בקשת ביקורת למנהלים");
}
/* test: 2 different come-back texts to each admin, requested by config.winbackTest */
async function winbackTest() {
  const st = botSet(), texts = (st.winbackTexts && st.winbackTexts.length ? st.winbackTexts : DEFAULT_BOT.winbackTexts);
  const order = texts.map((t, i) => i).sort(() => Math.random() - 0.5);
  let k = 0;
  for (const ph of devPhones()) {
    for (let n = 0; n < 2; n++) {
      const msg = "🧪 בדיקה (" + (n + 1) + "/2)\n\nפרסומת\n" + fill(texts[order[k++ % texts.length]] + (st.winbackFooter || ""), vars({}, { first: "" })).replace(/^\s*,\s*/, "").replace(/ {2,}/g, " ").replace(/ +(?=[,!])/g, "");
      await sendWA(ph, msg).catch(e => log("error", "בדיקה ל-" + ph + " נכשלה: " + e.message));
      await new Promise(r => setTimeout(r, 4000));
    }
  }
  log("winback", "נשלחו הודעות בדיקה למנהלים");
}
/* ---------- people from the store + one-off campaign ("we miss you") ---------- */
function buildPeople(docs) {
  const nowMs = Date.now(), people = {};
  for (const a of Object.values(docs)) {
    if (!a || a.kind !== "appt" || !a.phone) continue;
    const ph = pLocal(a.phone); if (!phoneOk(ph)) continue;
    const p = people[ph] || (people[ph] = { phone: ph, name: "", lastVisit: 0, future: false, lastActivity: 0, first: Infinity });
    p.first = Math.min(p.first, a.created || 0);
    if (a.name) p.name = a.name;
    const t = parseYmd(a.date).getTime() + toMin(a.time) * 60e3;
    p.lastActivity = Math.max(p.lastActivity, a.created || 0, a.cancelledAt || 0);
    if (live(a)) { if (t > nowMs) p.future = true; else p.lastVisit = Math.max(p.lastVisit, t); }
  }
  return people;
}
function mkAllowed(p, meta) {
  if (meta.optOut) return false;
  return meta.mkManual !== undefined ? !!meta.mkManual : (!!meta.marketingOk || p.first < MK_LEGACY_FROM);
}
/* campaign: last visit before c.before, no future appointment, ticked, no come-back message in the last c.recentDays days, not already sent for this campaign */
function campaignPick(docs, c) {
  const before = parseYmd(c.before).getTime(), recent = (+c.recentDays || 14) * 864e5, nowMs = Date.now();
  return Object.values(buildPeople(docs)).filter(p => {
    const meta = docs["c" + p.phone] || {};
    if (p.future || !p.lastVisit || p.lastVisit >= before || !mkAllowed(p, meta)) return false;
    if (meta.winbackAt && nowMs - meta.winbackAt < recent) return false;
    if (meta.campaignId === c.id) return false;
    return true;
  }).sort((x, y) => x.lastVisit - y.lastVisit);
}
let cpLast = 0, cpDay = "", cpCount = 0;
async function campaignTick(st) {
  const c = st.campaign; if (!c || !c.active || !c.id || !c.before || !Array.isArray(c.texts) || !c.texts.length) return false;
  const now = new Date(), wins = Array.isArray(st.winbackWindows) && st.winbackWindows.length ? st.winbackWindows : [[11, 18]];
  if (Array.isArray(c.days) && !c.days.includes(now.getDay())) return true;
  const h = now.getHours(), wi = wins.findIndex(w => h >= +w[0] && h < +w[1]);
  if (wi < 0) return true;
  const key = ymd(now) + "#" + wi; if (cpDay !== key) { cpDay = key; cpCount = 0; }
  if (cpCount >= (+c.maxPerDay || +st.winbackMaxPerWindow || 10)) return true;
  if (Date.now() - cpLast < (3 + Math.random() * 4) * 60e3) return true;
  const docs = await readStore(), list = campaignPick(docs, c);
  if (!list.length) { log("winback", "קמפיין " + c.id + " הסתיים"); return true; }
  const pick = list[0], name = ((docs["c" + pick.phone] || {}).name || pick.name || "").trim();
  const msg = "פרסומת\n" + fill(c.texts[randomInt(0, c.texts.length)] + (st.winbackFooter || ""), vars({ name }, { first: name.split(" ")[0] || "" })).replace(/^\s*,\s*/, "").replace(/ {2,}/g, " ").replace(/ +(?=[,!])/g, "");
  let err = "";
  try { await sendWA(pick.phone, msg); } catch (e) { if (e.code === "offline") throw e; err = e.code || e.message || "error"; } // a bad number must not block the whole campaign
  cpLast = Date.now(); if (!err) cpCount++;
  await changeStore(d => { d["c" + pick.phone] = Object.assign({ kind: "client", phone: pick.phone, name }, d["c" + pick.phone] || {}, err ? { campaignId: c.id, campaignErr: String(err).slice(0, 60) } : { winbackAt: Date.now(), campaignId: c.id }); return d; }, err ? "campaign skip" : "campaign message");
  if (err) { log("error", "קמפיין: לא נשלח ל-" + (name || pick.phone) + " (" + err + ") – עוברים לבא"); return true; }
  log("winback", "קמפיין: נשלח ל-" + (name || pick.phone) + " (נשארו " + (list.length - 1) + ")");
  return true;
}
const MK_LEGACY_FROM = Date.parse("2026-12-06T20:00:00Z");
async function winbackTick() {
  if (wbBusy || waState !== "open") return;
  if (CFG.testAll) {
    wbBusy = true;
    try {
      const to = pLocal(String(CFG.testAll));
      await updateFile("config.json", readConfig, writeConfig, c => { if (!c.testAll) return null; delete c.testAll; return c; }, "test all done");
      CFG = await readConfig(); if (phoneOk(to)) await testAllMessages(to);
    } catch (e) { log("error", "בדיקה: " + e.message); } finally { wbBusy = false; }
    return;
  }
  if (CFG.confirmTest) {
    wbBusy = true;
    try {
      await updateFile("config.json", readConfig, writeConfig, c => { if (!c.confirmTest) return null; delete c.confirmTest; return c; }, "confirm test done");
      CFG = await readConfig();
      const d = new Date(); d.setDate(d.getDate() + 1);
      for (const ph of devPhones()) {
        const a = { name: "דני", phone: ph, date: ymd(d), time: "18:00", dur: 30, note: ((CFG.services || [])[0] || {}).name || "תספורת גבר" };
        await sendWA(ph, "🧪 דוגמה – הודעת אישור שהלקוח מקבל:\n\n" + fill(botSet().confirm, vars(a))).catch(e => log("error", "דוגמה נכשלה: " + e.message));
        await new Promise(r => setTimeout(r, 4000));
      }
      log("test", "דוגמת אישור נשלחה למנהלים");
    } catch (e) { log("error", "בדיקה: " + e.message); } finally { wbBusy = false; }
    return;
  }
  if (CFG.reviewTest) {
    wbBusy = true;
    try {
      await updateFile("config.json", readConfig, writeConfig, c => { if (!c.reviewTest) return null; delete c.reviewTest; return c; }, "review test done");
      CFG = await readConfig(); await reviewTest();
    } catch (e) { log("error", "בדיקה: " + e.message); } finally { wbBusy = false; }
    return;
  }
  if (CFG.winbackTest) {
    wbBusy = true;
    try {
      await updateFile("config.json", readConfig, writeConfig, c => { if (!c.winbackTest) return null; delete c.winbackTest; return c; }, "winback test done");
      CFG = await readConfig(); await winbackTest();
    } catch (e) { log("error", "בדיקה: " + e.message); } finally { wbBusy = false; }
    return;
  }
  const now = new Date(), st = botSet();
  if (st.campaign && st.campaign.active) {
    wbBusy = true;
    try { CFG = await readConfig(); if (await campaignTick(botSet())) return; } catch (e) { log("error", "קמפיין: " + e.message); return; } finally { wbBusy = false; }
  }
  if (!st.winback) return;
  if (!(st.winbackDaysOfWeek || [3, 4]).includes(now.getDay())) return;
  /* sending windows, e.g. [[11,14],[19,21]] = a wave late morning and a wave in the evening; each window has its own cap */
  const wins = Array.isArray(st.winbackWindows) && st.winbackWindows.length ? st.winbackWindows : [[11, 18]];
  const h = now.getHours(), wi = wins.findIndex(w => h >= +w[0] && h < +w[1]);
  if (wi < 0) return;
  const today = ymd(now) + "#" + wi;
  if (wbDay !== today) { wbDay = today; wbCount = 0; }
  if (wbCount >= (+st.winbackMaxPerWindow || +st.winbackMaxPerDay || 10)) return;
  if (Date.now() - wbLast < (3 + Math.random() * 4) * 60e3) return; // space messages out
  wbBusy = true;
  try {
    CFG = await readConfig();
    const docs = await readStore(), days = (+st.winbackDays || 14) * 864e5, nowMs = Date.now(), people = {};
    for (const a of Object.values(docs)) {
      if (!a || a.kind !== "appt" || !a.phone) continue;
      const ph = pLocal(a.phone); if (!phoneOk(ph)) continue;
      const p = people[ph] || (people[ph] = { phone: ph, name: "", lastVisit: 0, future: false, lastActivity: 0, first: Infinity });
      p.first = Math.min(p.first, a.created || 0);
      if (a.name) p.name = a.name;
      const t = parseYmd(a.date).getTime() + toMin(a.time) * 60e3;
      p.lastActivity = Math.max(p.lastActivity, a.created || 0, a.cancelledAt || 0);
      if (live(a)) { if (t > nowMs) p.future = true; else p.lastVisit = Math.max(p.lastVisit, t); }
    }
    const pick = Object.values(people).filter(p => {
      const meta = docs["c" + p.phone] || {};
      if (meta.optOut || p.future) return false;
      // advertising needs prior consent (Communications Law 30A); clients registered before MK_LEGACY_FROM are the owner's friends: allowed unless unticked in the admin
      const allowed = meta.mkManual !== undefined ? !!meta.mkManual : (!!meta.marketingOk || p.first < MK_LEGACY_FROM);
      if (!allowed) return false;
      const ref = p.lastVisit || p.lastActivity;
      if (!ref || nowMs - ref < days || nowMs - p.lastActivity < days) return false; // came or contacted us recently
      if (meta.lastContact && nowMs - meta.lastContact < days) return false;
      if (meta.winbackAt && (meta.winbackAt > ref || nowMs - meta.winbackAt < 30 * 864e5)) return false; // one message per absence, max once a month
      return true;
    }).sort((x, y) => (x.lastVisit || x.lastActivity) - (y.lastVisit || y.lastActivity))[0];
    if (!pick) return;
    const texts = (st.winbackTexts && st.winbackTexts.length ? st.winbackTexts : DEFAULT_BOT.winbackTexts);
    const name = ((docs["c" + pick.phone] || {}).name || pick.name || "").trim();
    const msg = "פרסומת\n" + fill(texts[randomInt(0, texts.length)] + (st.winbackFooter || ""), vars({ name }, { first: name.split(" ")[0] || "" })).replace(/^\s*,\s*/, "").replace(/ {2,}/g, " ").replace(/ +(?=[,!])/g, "");
    try { await sendWA(pick.phone, msg); }
    catch (e) { if (e.code !== "nowa") throw e; }
    wbCount++; wbLast = Date.now();
    await changeStore(d => { d["c" + pick.phone] = Object.assign({ kind: "client", phone: pick.phone, name }, d["c" + pick.phone] || {}, { winbackAt: Date.now() }); return d; }, "come-back message");
    log("winback", "הודעת חזרה נשלחה ל-" + (name || pick.phone));
  } catch (e) { log("error", "הודעות חזרה: " + e.message); }
  finally { wbBusy = false; }
}

/* client replies "ביטול": cancel his next appointment, tell him and the admins */
async function clientCancel(jid, pnJid) {
  const phone = pnJid ? "0" + pnJid.split("@")[0].replace(/^972/, "") : "";
  const reply = t => waSend(jid, { text: t }).catch(() => {});
  if (!phoneOk(phone)) { await reply("לא הצלחתי לזהות את המספר. לביטול כתבו ל" + vars({}).biz + ": " + (CFG.wa || "")); return; }
  try {
    CFG = await readConfig();
    const st = botSet(), now = Date.now();
    let found = null, late = false;
    await changeStore(d => {
      const next = Object.entries(d).filter(([, a]) => live(a) && a.kind === "appt" && pLocal(a.phone) === phone && a.date && a.time)
        .map(([id, a]) => [id, a, parseYmd(a.date).getTime() + toMin(a.time) * 60e3]).filter(x => x[2] > now).sort((x, y) => x[2] - y[2])[0];
      if (!next) return null;
      found = next[1];
      if (next[2] - now < (+st.cancelMinBefore || 60) * 60e3) { late = true; return null; }
      d[next[0]] = Object.assign({}, next[1], { status: "cancelled", cancelledAt: now, cancelledBy: "client", cancelNotified: true });
      return d;
    }, "client cancelled");
    if (!found) { await reply("לא מצאתי תור קרוב על המספר הזה. לקביעת תור: " + siteUrl()); return; }
    if (late) { await reply("אי אפשר לבטל דרך הבוט פחות מ-" + (+st.cancelMinBefore || 60) + " דקות לפני התור. כתבו ל" + vars({}).biz + ": " + (CFG.wa || "")); return; }
    await reply(fill(st.cancelOk, vars(found)));
    for (const ph of adminPhones()) await sendWA(ph, fill(st.adminCancel, vars(found, { by: " על ידי הלקוח" }))).catch(() => {});
    log("cancel", "הלקוח " + (found.name || phone) + " ביטל את התור " + found.date + " " + found.time);
  } catch (e) { log("error", "ביטול על ידי לקוח נכשל: " + e.message); await reply("משהו השתבש. כתבו ל" + vars({}).biz + ": " + (CFG.wa || "")); }
}
async function sendWA(phone, text) {
  if (waState !== "open") throw Object.assign(new Error("whatsapp offline"), { code: "offline" });
  const intl = pIntl(phone);
  const [r] = await sock.onWhatsApp(intl);
  if (!r || !r.exists) throw Object.assign(new Error("not on whatsapp"), { code: "nowa" });
  const m = await waSend(r.jid, { text });
  if (m && m.key && m.key.id) { DLV.set(m.key.id, { t: Date.now(), ph: pLocal(phone), txt: String(text).split("\n")[0].slice(0, 60), st: 1 }); dlvDirty = true; }
}
/* delivery receipts: 1 sent · 2 on WhatsApp server · 3 delivered to the phone · 4 read — saved to the store every few minutes */
const DLV = new Map(); let dlvDirty = false;
async function dlvFlush() {
  if (!dlvDirty) return; dlvDirty = false;
  try {
    const now = Date.now();
    await changeStore(d => {
      const old = (d.deliverylog && d.deliverylog.items) || [], byId = new Map(old.map(x => [x.id, x]));
      for (const [id, v] of DLV) byId.set(id, Object.assign({ id }, v));
      const items = [...byId.values()].filter(x => now - x.t < 3 * 864e5).sort((x, y) => y.t - x.t).slice(0, 300);
      d.deliverylog = { kind: "deliverylog", items }; return d;
    }, "delivery receipts");
    for (const [id, v] of DLV) if (now - v.t > 864e5) DLV.delete(id);
  } catch (e) { dlvDirty = true; log("error", "אישורי מסירה: " + e.message); }
}

/* ---------- verification codes + anti-spam (memory only) ---------- */
const OTP = new Map(); // phone -> {code, exp, tries}
const hits = new Map(); // key -> [timestamps]
function tooMany(key, max, ms) {
  const now = Date.now(), arr = (hits.get(key) || []).filter(t => now - t < ms);
  arr.push(now); hits.set(key, arr); return arr.length > max;
}

/* ---------- HTTP API ---------- */
function send(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Content-Type, X-Admin", "Access-Control-Allow-Methods": "GET, POST, OPTIONS" });
  res.end(JSON.stringify(obj));
}
function body(req, max = 1e5) {
  return new Promise((ok, no) => { let d = ""; req.on("data", c => { d += c; if (d.length > max) req.destroy(); }); req.on("end", () => { try { ok(d ? JSON.parse(d) : {}); } catch (e) { no(e); } }); });
}
const ipOf = req => String(req.headers["cf-connecting-ip"] || req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === "OPTIONS") return send(res, 204, {});
    const url = new URL(req.url, "http://x");
    const p = url.pathname;

    if (p === "/health") return send(res, 200, { ok: true, wa: waState });

    /* the client tapped "מגיעים" or "צריך לשנות" in the evening reminder (the link opens the salon's site, which calls here) */
    if (p === "/api/r" && req.method === "POST") {
      const b = await body(req), L = LINKS.get(String(b.tok || "")), act = String(b.a || "");
      if (!L) return send(res, 404, { error: "expired" });
      if (L.test) {
        if (act === "yes" && !L.answer) { L.answer = "yes"; saveLinks(); sendWA(L.phone, "מעולה, נתראה! ✂️").catch(() => {}); log("booking", "קישור (ניסיון): " + L.phone + " אישר הגעה"); }
        return send(res, 200, { ok: true, test: true, time: "18:30", tomorrow: true });
      }
      CFG = await readConfig();
      const st = botSet(), now = Date.now(); let a = null, late = false, did = false;
      await changeStore(d => {
        const x = d[L.id]; if (!x || !live(x) || x.kind !== "appt") return null;
        a = x; const start = parseYmd(x.date).getTime() + toMin(x.time) * 60e3;
        if (act === "yes" && !x.confirmed) { d[L.id] = Object.assign({}, x, { confirmed: true, confirmedAt: now }); did = true; return d; }
        if (act === "cancel") {
          if (start - now < (+st.cancelMinBefore || 60) * 60e3) { late = true; return null; }
          d[L.id] = Object.assign({}, x, { status: "cancelled", cancelledAt: now, cancelledBy: "client", cancelNotified: true }); did = true; return d;
        }
        return null;
      }, "client answered the reminder");
      if (!a) return send(res, 200, { ok: false, gone: true });
      const out = { ok: true, date: a.date, time: a.time, name: String(a.name || "").split(" ")[0], late };
      if (did && act === "yes") { sendWA(L.phone, "מעולה, נתראה! ✂️").catch(() => {}); log("booking", (a.name || L.phone) + " אישר הגעה (" + a.date + " " + a.time + ")"); }
      if (did && act === "cancel") {
        out.cancelled = true;
        sendWA(L.phone, fill(st.cancelOk, vars(a))).catch(() => {});
        for (const ph of adminPhones()) sendWA(ph, fill(st.adminCancel, vars(a, { by: " על ידי הלקוח (לשינוי תאריך)" }))).catch(() => {});
        log("cancel", "הלקוח " + (a.name || L.phone) + " ביטל כדי לשנות תאריך: " + a.date + " " + a.time);
      }
      return send(res, 200, out);
    }

    /* the Centre des bots announces a stop/restart before doing it: same protection as /local/test */
    if (p === "/local/bye" && req.method === "POST") {
      if (req.headers["cf-connecting-ip"] || req.headers["x-forwarded-for"] || req.headers["x-local-key"] !== LOCAL_KEY) return send(res, 403, { error: "forbidden" });
      const b = await body(req); return send(res, 200, { ok: await statusBye(b.kind === "stop" ? "stop" : "restart") });
    }

    /* test message from the server itself (Centre des bots / test-bots.sh): never through the public tunnel, key file required, admins only */
    if (p === "/local/test" && req.method === "POST") {
      if (req.headers["cf-connecting-ip"] || req.headers["x-forwarded-for"] || req.headers["x-local-key"] !== LOCAL_KEY) return send(res, 403, { error: "forbidden" });
      const b = await body(req), ph = pLocal(b.phone || "");
      const list = ph ? devPhones().filter(x => x === ph) : devPhones();
      if (!list.length) return send(res, 400, { error: "not admin" });
      try {
        for (const x of list) await sendWA(x, "🧪 בדיקה מהשרת ✅\nהבוט של " + vars({}).biz + " מחובר ועובד.\n" + new Date().toLocaleString("he-IL", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }));
        log("test", "הודעת בדיקה מהשרת נשלחה ל-" + list.join(", "));
        return send(res, 200, { ok: true });
      } catch (e) { return send(res, 503, { error: e.code || e.message }); }
    }

    if (p === "/otp" && req.method === "POST") {
      const b = await body(req), phone = pLocal(b.phone);
      if (!phoneOk(phone)) return send(res, 400, { error: "phone" });
      if (tooMany("otp-ip:" + ipOf(req), 8, 3600e3) || tooMany("otp-ph:" + phone, 3, 600e3)) return send(res, 429, { error: "rate" });
      const code = String(randomInt(1000, 10000));
      OTP.set(phone, { code, exp: Date.now() + 10 * 60e3, tries: 0 });
      try { await sendWA(phone, fill(botSet().otp, vars({}, { code }))); }
      catch (e) { return send(res, e.code === "nowa" ? 400 : 503, { error: e.code === "nowa" ? "nowa" : "offline" }); }
      log("otp", "קוד נשלח ל-" + phone);
      return send(res, 200, { ok: true });
    }

    /* customer review: verified phone (code) + must be a client; public part goes to config.reviews (no phone) */
    if (p === "/review" && req.method === "POST") {
      const b = await body(req), phone = pLocal(b.phone), o = OTP.get(phone);
      if (!o || o.exp < Date.now()) return send(res, 400, { error: "expired" });
      if (String(b.code || "").trim() !== o.code) { o.tries++; if (o.tries >= 5) OTP.delete(phone); return send(res, 400, { error: "code" }); }
      const name = String(b.name || "").trim().replace(/\s+/g, " ").slice(0, 30), text = String(b.text || "").trim().slice(0, 300), stars = Math.max(1, Math.min(5, Math.round(+b.stars || 0)));
      if (!name || !stars) return send(res, 400, { error: "bad" });
      const docs = await readStore();
      OTP.delete(phone);
      const meta = docs["c" + phone] || {}, id = meta.reviewId || ("r" + Date.now().toString(36) + randomInt(100, 999));
      const rv = { id, name, stars, text, date: ymd(new Date()) };
      await updateFile("config.json", readConfig, writeConfig, c => { c.reviews = (c.reviews || []).filter(r => r.id !== id); c.reviews.unshift(rv); c.reviews = c.reviews.slice(0, 200); return c; }, "review " + stars + "★");
      await changeStore(d => { d["c" + phone] = Object.assign({ kind: "client", phone, name }, d["c" + phone] || {}, { reviewId: id }); return d; }, "review link");
      CFG = await readConfig();
      for (const ph of adminPhones()) sendWA(ph, "⭐ ביקורת חדשה באתר\n" + "★".repeat(stars) + "☆".repeat(5 - stars) + "\n" + name + " · " + phone + (text ? "\n\n" + text : "")).catch(() => {});
      log("review", "ביקורת " + stars + "★ מ-" + name);
      return send(res, 200, { ok: true, review: rv });
    }

    /* "find my appointments" from any device: verified phone (code) -> his upcoming appointments, with cancel tokens */
    if (p === "/mine" && req.method === "POST") {
      const b = await body(req), phone = pLocal(b.phone), o = OTP.get(phone);
      if (!o || o.exp < Date.now()) return send(res, 400, { error: "expired" });
      if (String(b.code || "").trim() !== o.code) { o.tries++; if (o.tries >= 5) OTP.delete(phone); return send(res, 400, { error: "code" }); }
      OTP.delete(phone);
      const today = ymd(new Date()), mk = () => createHash("sha256").update(String(Math.random()) + Date.now() + phone).digest("hex").slice(0, 24);
      let docs = await readStore();
      const mineOf = d => Object.entries(d).filter(([, a]) => live(a) && a.kind === "appt" && a.date >= today && pLocal(a.phone) === phone);
      if (mineOf(docs).some(([, a]) => !a.ctok)) docs = await changeStore(d => { let ch = false; mineOf(d).forEach(([id, a]) => { if (!a.ctok) { d[id] = Object.assign({}, a, { ctok: mk() }); ch = true; } }); return ch ? d : null; }, "cancel tokens");
      const list = mineOf(docs).map(([id, a]) => ({ id, ctok: a.ctok || "", day: a.date, time: a.time, svc: String(a.note || "").replace(/ ⚠️.*$/, ""), total: +a.price || 0 }))
        .sort((x, y) => (x.day + x.time).localeCompare(y.day + y.time));
      log("mine", phone + " ביקש את התורים שלו (" + list.length + ")");
      return send(res, 200, { ok: true, list });
    }

    if (p === "/book" && req.method === "POST") {
      const b = await body(req), phone = pLocal(b.phone), o = OTP.get(phone);
      const trusted = phoneOk(phone) && typeof b.dtok === "string" && b.dtok.length === 32 && b.dtok === devTok(phone);
      if (b.dtok && !trusted) return send(res, 400, { error: "dtok" });
      if (!trusted) {
        if (!o || o.exp < Date.now()) return send(res, 400, { error: "expired" });
        if (String(b.code || "").trim() !== o.code) { o.tries++; if (o.tries >= 5) OTP.delete(phone); return send(res, 400, { error: "code" }); }
      } else if (tooMany("dtok-ph:" + phone, 5, 3600e3)) return send(res, 429, { error: "rate" });
      const name = String(b.name || "").trim().slice(0, 40);
      if (!name) return send(res, 400, { error: "name" });
      CFG = await readConfig();
      const svc = (CFG.services || []).find(s => s.id === b.svc);
      if (!svc) return send(res, 400, { error: "service" });
      const dur = +svc.dur || 30, st = botSet();
      let result = "ok", rec = null, newId = null;
      const ctok = createHash("sha256").update(String(Math.random()) + Date.now() + phone).digest("hex").slice(0, 24);
      await changeStore(docs => {
        const today = ymd(new Date());
        const mine = Object.values(docs).filter(a => live(a) && a.kind === "appt" && a.date >= today && pLocal(a.phone) === phone).length;
        if (mine >= (+st.maxFuturePerPhone || 2)) { result = "limit"; return null; }
        const f = slotFree(docs, b.day, b.time, dur);
        if (f !== "ok") { result = f; return null; }
        rec = { kind: "appt", date: b.day, time: b.time, dur, name, phone, note: svc.name, price: +svc.price || 0, source: "web", confirmSent: true, created: Date.now(), reminded: false, ctok };
        const ref = String(b.src || "").toLowerCase().replace(/[^a-z0-9_-]/g, "").slice(0, 20); if (ref) rec.ref = ref;
        newId = "w" + Date.now().toString(36) + randomInt(100, 999);
        docs[newId] = rec;
        if (b.mk === true) docs["c" + phone] = Object.assign({ kind: "client", phone, name }, docs["c" + phone] || {}, { marketingOk: true, marketingAt: Date.now(), marketingVia: "site" });
        return docs;
      }, "booking " + b.day + " " + b.time);
      if (result !== "ok") return send(res, 409, { error: result });
      OTP.delete(phone);
      log("booking", name + " · " + phone + " · " + b.day + " " + b.time + " · " + svc.name);
      setTimeout(() => gcalTick(true), 1500);
      if (st.sendConfirm) sendWA(phone, fill(st.confirm, vars(rec))).catch(e => log("error", "אישור ללקוח נכשל: " + e.message));
      if (st.notifyAdmin) for (const ph of adminPhones()) sendWA(ph, fill(st.adminNew, vars(rec))).catch(e => log("error", "הודעה למנהל " + ph + " נכשלה: " + e.message));
      return send(res, 200, { ok: true, id: newId, ctok, dtok: devTok(phone) });
    }

    /* customer cancels from "התורים שלי" with the private token he got when booking */
    if (p === "/cancel" && req.method === "POST") {
      const b = await body(req);
      if (tooMany("cancel-ip:" + ipOf(req), 10, 3600e3)) return send(res, 429, { error: "rate" });
      if (!b.id || !b.ctok) return send(res, 400, { error: "bad" });
      CFG = await readConfig();
      const st = botSet(), now = Date.now();
      let found = null, result = "ok";
      await changeStore(d => {
        const a = d[b.id];
        if (!a || a.ctok !== String(b.ctok)) { result = "notfound"; return null; }
        if (!live(a)) { result = "already"; return null; }
        const t = parseYmd(a.date).getTime() + toMin(a.time) * 60e3;
        if (t <= now) { result = "past"; return null; }
        if (t - now < (+st.cancelMinBefore || 60) * 60e3) { result = "late"; return null; }
        found = a;
        d[b.id] = Object.assign({}, a, { status: "cancelled", cancelledAt: now, cancelledBy: "client", cancelNotified: true });
        return d;
      }, "client cancelled (site)");
      if (result !== "ok") return send(res, result === "notfound" ? 404 : 409, { error: result, minutes: +st.cancelMinBefore || 60 });
      log("cancel", "הלקוח " + (found.name || found.phone) + " ביטל באתר את התור " + found.date + " " + found.time);
      sendWA(found.phone, fill(st.cancelOk, vars(found))).catch(() => {});
      for (const ph of adminPhones()) sendWA(ph, fill(st.adminCancel, vars(found, { by: " על ידי הלקוח" }))).catch(() => {});
      return send(res, 200, { ok: true });
    }

    /* ----- admin (key = sha256 of the admin password) ----- */
    if (p.startsWith("/admin/")) {
      if (req.headers["x-admin"] !== adminKey()) return send(res, 401, { error: "auth" });
      if (p === "/admin/status") return send(res, 200, { wa: waState, qr: pairCode ? null : lastQr, pair: pairCode, me, gcal: gcalState, url: tunnelUrl, log: LOG.slice(0, 60) });
      /* the admin panel reads/writes its two files through the bot, so a new device needs only user + password (no GitHub key) */
      if (p === "/admin/gh" && req.method === "POST") {
        const b = await body(req, 8e6), file = String(b.path || "");
        if (!["data.enc.json", "config.json"].includes(file)) return send(res, 400, { error: "path" });
        try {
          if (b.op === "get") { const j = await ghReq("GET", file); return send(res, 200, j ? { sha: j.sha, content: j.content } : { none: true }); }
          if (b.op === "put" && typeof b.content === "string") {
            const gb = { message: String(b.message || "admin").slice(0, 200), content: b.content, branch: GH.branch };
            if (b.sha) gb.sha = b.sha;
            const j = await ghReq("PUT", file, gb); shas[file] = j.content.sha;
            return send(res, 200, { sha: j.content.sha });
          }
          return send(res, 400, { error: "op" });
        } catch (e) { return send(res, e.status === 409 || e.status === 422 ? 409 : 502, { error: "github", status: e.status || 0 }); }
      }
      if (p === "/admin/test" && req.method === "POST") {
        const b = await body(req);
        try { CFG = await readConfig(); const list = b.phone ? [b.phone] : devPhones(); for (const ph of list) await sendWA(ph, "בדיקה ✅ הבוט של " + vars({}).biz + " עובד."); log("test", "הודעת בדיקה נשלחה ל-" + list.join(", ")); return send(res, 200, { ok: true, sent: list }); }
        catch (e) { return send(res, 503, { error: e.code || e.message }); }
      }
      if (p === "/admin/cancel" && req.method === "POST") {
        const b = await body(req);
        try { setTimeout(inboxTick, 500); return send(res, 200, { ok: true }); }
        catch (e) { return send(res, 503, { error: e.code || e.message }); }
      }
      if (p === "/admin/send" && req.method === "POST") {
        const b = await body(req), text = String(b.text || "").trim().slice(0, 3000);
        if (!phoneOk(b.phone) || !text) return send(res, 400, { error: "bad" });
        try { await sendWA(b.phone, text); log("send", "הודעה נשלחה ל-" + pLocal(b.phone)); return send(res, 200, { ok: true }); }
        catch (e) { return send(res, 503, { error: e.code || e.message }); }
      }
      if (p === "/admin/chats") {
        let names = {}; try { const d = await readStoreCached(); for (const v of Object.values(d)) if (v && v.kind === "client" && v.phone) names[pLocal(v.phone)] = v.name; } catch (_) {}
        const list = Object.entries(CHATS).map(([k, c]) => { const l = c.msgs[c.msgs.length - 1] || {}; const phone = /^05\d{8}$/.test(k) ? k : ""; return { k, phone, name: names[phone] || c.name || "", last: l.text || "", me: l.me || 0, t: l.t || c.t || 0, unread: c.unread || 0 }; })
          .sort((a, b) => b.t - a.t).slice(0, 200);
        return send(res, 200, { ok: true, wa: waState, list });
      }
      if (p === "/admin/chat") {
        const k = url.searchParams.get("k") || "", c = CHATS[k];
        if (!c) return send(res, 404, { error: "nochat" });
        if (url.searchParams.get("read") === "1" && c.unread) { c.unread = 0; chatSave(); }
        return send(res, 200, { ok: true, wa: waState, k, name: c.name || "", msgs: c.msgs.slice(-150) });
      }
      if (p === "/admin/reply" && req.method === "POST") {
        const b = await body(req), text = String(b.text || "").trim().slice(0, 3000), c = CHATS[b.k];
        if (!c || !text) return send(res, 400, { error: "bad" });
        if (waState !== "open") return send(res, 503, { error: "offline" });
        try { await waSend(c.jid || c.lid || b.k, { text }); c.unread = 0; chatSave(); log("chat", "תשובה נשלחה מהצ'אט ל-" + (/^05/.test(b.k) ? b.k : (c.name || "לקוח"))); return send(res, 200, { ok: true }); }
        catch (e) { return send(res, 503, { error: e.message }); }
      }
      if (p === "/admin/logout" && req.method === "POST") {
        try { await sock.logout(); } catch (_) {}
        return send(res, 200, { ok: true });
      }
    }
    send(res, 404, { error: "not found" });
  } catch (e) { log("error", "שגיאה: " + e.message); send(res, 500, { error: "server" }); }
});

/* ---------- reminders: every minute ---------- */
let reminderBusy = false;
/* journey: confirmation for appointments Ariel adds by hand + evening-before reminder */
const MANUAL_ADMIN_FROM = Date.parse("2026-12-02T05:30:00Z"); // admin notice for manual appointments, only new ones
const MANUAL_CONFIRM_FROM = Date.parse("2026-11-05T15:30:00Z"); // never message appointments added before this feature
let journeyBusy = false;
async function journeyTick() {
  if (journeyBusy || waState !== "open") return;
  journeyBusy = true;
  try {
    CFG = await readConfig();
    const st = botSet(), now = Date.now(), nowD = new Date(), today = ymd(nowD);
    const tmr = new Date(nowD); tmr.setDate(tmr.getDate() + 1); const tomorrow = ymd(tmr);
    const docs = await readStore(), conf = [], eve = [], adm = [];
    for (const [id, a] of Object.entries(docs)) {
      if (!live(a) || a.kind !== "appt" || !a.date || !a.time || a.date < today) continue;
      const t = parseYmd(a.date).getTime() + toMin(a.time) * 60e3;
      if (t <= now) continue;
      if (st.notifyAdmin && a.source !== "web" && a.adminNotified === undefined && (a.created || 0) >= MANUAL_ADMIN_FROM && now - a.created > 2 * 60e3) adm.push([id, a]);
      if (!a.phone) continue;
      if (st.confirmManual && a.source !== "web" && a.confirmSent === undefined && (a.created || 0) >= MANUAL_CONFIRM_FROM && now - a.created > 2 * 60e3) conf.push([id, a]);
      else if (st.eveRemind && !a.eveReminded && a.date === tomorrow && nowD.getHours() >= (+st.eveRemindHour || 20) && nowD.getHours() < 22 && (!a.created || now - a.created > 3 * 3600e3)) eve.push([id, a]);
    }
    const doneC = [], doneE = [], doneA = [];
    for (const [id, a] of adm) {
      for (const ph of adminPhones()) await sendWA(ph, fill(st.adminNew, vars(a)) + "\n✍️ נקבע ידנית בניהול").catch(e => log("error", "הודעה למנהל " + ph + " נכשלה: " + e.message));
      log("booking", "הודעה למנהלים: תור ידני של " + (a.name || a.phone || "") + " (" + a.date + " " + a.time + ")"); doneA.push(id);
    }
    for (const [id, a] of conf) {
      try { await sendWA(a.phone, fill(st.confirm, vars(a))); log("confirm", "אישור נשלח ל-" + (a.name || a.phone) + " (תור שהוזן ידנית)"); doneC.push(id); }
      catch (e) { log("error", "אישור נכשל ל-" + pLocal(a.phone) + ": " + e.message); if (e.code === "nowa") doneC.push(id); }
    }
    for (const [id, a] of eve) {
      try {
        const L = rsvpLinks({ id, phone: pLocal(a.phone) }), txt = String(st.eveReminder).replace(/\n*[^\n]*השיבו \*ביטול\*[^\n]*/, "");
        await sendWA(a.phone, fill(txt.includes("{ok}") ? txt : txt + RSVP_BLOCK, vars(a, L)));
        log("reminder", "תזכורת ערב (עם אישור הגעה) נשלחה ל-" + (a.name || a.phone)); doneE.push(id);
      }
      catch (e) { log("error", "תזכורת ערב נכשלה ל-" + pLocal(a.phone) + ": " + e.message); if (e.code === "nowa") doneE.push(id); }
    }
    if (doneC.length || doneE.length || doneA.length) await changeStore(d => { doneC.forEach(id => { if (d[id]) d[id].confirmSent = true; }); doneE.forEach(id => { if (d[id]) d[id].eveReminded = true; }); doneA.forEach(id => { if (d[id]) d[id].adminNotified = true; }); return d; }, "journey messages sent");
  } catch (e) { log("error", "הודעות מסלול: " + e.message); }
  finally { journeyBusy = false; }
}

async function reminderTick() {
  if (reminderBusy || waState !== "open") return;
  reminderBusy = true;
  try {
    CFG = await readConfig();
    const st = botSet(); if (!st.sendReminder) return;
    const lead = (+st.reminderMin || 60) * 60e3, now = Date.now();
    const docs = await readStore();
    const due = Object.entries(docs).filter(([, a]) => live(a) && a.kind === "appt" && a.phone && !a.reminded && !a.eveReminded && a.date && a.time).filter(([, a]) => {
      const t = parseYmd(a.date).getTime() + toMin(a.time) * 60e3;
      return t - now <= lead && t > now; // inside the reminder window, still in the future
    });
    const fresh = due.filter(([, a]) => a.created && now - a.created < 90 * 60e3).map(([id]) => id); // just booked: the confirmation is enough
    if (fresh.length) { await changeStore(d => { fresh.forEach(id => { if (d[id]) d[id].reminded = true; }); return d; }, "skip reminder (just booked)"); due.splice(0, due.length, ...due.filter(([id]) => !fresh.includes(id))); }
    if (!due.length) return;
    const sent = [];
    for (const [id, a] of due) {
      try { await sendWA(a.phone, fill(st.reminder, vars(a))); sent.push(id); log("reminder", "תזכורת נשלחה ל-" + (a.name || a.phone) + " (" + a.time + ")"); }
      catch (e) { log("error", "תזכורת נכשלה ל-" + pLocal(a.phone) + ": " + e.message); if (e.code === "nowa") sent.push(id); }
    }
    if (sent.length) await changeStore(d => { sent.forEach(id => { if (d[id]) d[id].reminded = true; }); return d; }, "reminders sent");
  } catch (e) { log("error", "בדיקת תזכורות נכשלה: " + e.message); }
  finally { reminderBusy = false; }
}

/* appointments cancelled in the admin panel: tell the client and all admins (once) */
async function cancelNotices(docs) {
  const today = ymd(new Date()), recent = Date.now() - 24 * 3600e3;
  const todo = Object.entries(docs).filter(([, a]) => a && a.kind === "appt" && a.status === "cancelled" && !a.cancelNotified && (a.cancelledAt || 0) > recent && a.date >= today);
  if (!todo.length) return;
  CFG = await readConfig();
  const st = botSet(), done = [];
  for (const [id, a] of todo) {
    const byClient = a.cancelledBy === "client";
    if (!byClient && a.phone) await sendWA(a.phone, fill(st.cancel, vars(a))).catch(e => log("error", "הודעת ביטול ללקוח נכשלה: " + e.message));
    for (const ph of adminPhones()) await sendWA(ph, fill(st.adminCancel, vars(a, { by: byClient ? " על ידי הלקוח" : " על ידי " + ((CFG.biz && CFG.biz.name) || "אריאל") }))).catch(() => {});
    done.push(id); log("cancel", "ביטול נשלח: " + (a.name || a.phone) + " " + a.date + " " + a.time);
  }
  await changeStore(d => { done.forEach(id => { if (d[id]) d[id].cancelNotified = true; }); return d; }, "cancellation notices sent");
}

/* ---------- inbox (Apps Script): bookings made while the bot was off; then confirmations ---------- */
let inboxBusy = false;
async function inboxTick() {
  if (inboxBusy) return; inboxBusy = true;
  try {
    let docs = await readStore();
    const ib = Object.values(docs).find(d => d && d.kind === "inbox" && d.url);
    if (ib) {
      const r = await fetch(ib.url, { method: "POST", headers: { "Content-Type": "text/plain" }, body: JSON.stringify({ action: "list", secret: ib.secret }), redirect: "follow" });
      const j = await r.json().catch(() => ({}));
      if (j.ok && j.items && j.items.length) {
        CFG = await readConfig();
        docs = await changeStore(d => {
          for (const x of j.items) {
            if (d[x.id]) continue;
            const clash = Object.values(d).some(a => live(a) && a.date === x.day && a.time && toMin(x.time) < toMin(a.time) + (+a.dur || 0) && toMin(x.time) + x.dur > toMin(a.time));
            d[x.id] = { kind: "appt", date: x.day, time: x.time, dur: x.dur, name: x.name, phone: x.phone, note: x.svcName + (clash ? " ⚠️ חפיפה עם תור אחר" : ""), price: x.price, source: "web", confirmSent: false, created: x.created, reminded: false, ctok: x.ctok || "" };
          }
          return d;
        }, "bookings from inbox");
        await fetch(ib.url, { method: "POST", headers: { "Content-Type": "text/plain" }, body: JSON.stringify({ action: "ack", secret: ib.secret, ids: j.items.map(x => x.id) }), redirect: "follow" });
        log("booking", j.items.length + " תורים נכנסו מתיבת ההזמנות");
      }
    }
    if (waState !== "open") return;
    await cancelNotices(docs);
    const todo = Object.entries(docs).filter(([, a]) => live(a) && a.kind === "appt" && a.confirmSent === false && a.date >= ymd(new Date()));
    if (!todo.length) return;
    CFG = await readConfig();
    const st = botSet(), done = [];
    for (const [id, a] of todo) {
      try {
        if (st.sendConfirm) await sendWA(a.phone, fill(st.confirm, vars(a)));
        if (st.notifyAdmin) for (const ph of adminPhones()) await sendWA(ph, fill(st.adminNew, vars(a))).catch(() => {});
        done.push(id); log("booking", "אישור נשלח ל-" + (a.name || a.phone) + " (" + a.date + " " + a.time + ")");
      } catch (e) { if (e.code === "nowa") done.push(id); log("error", "אישור נכשל ל-" + pLocal(a.phone) + ": " + e.message); }
    }
    if (done.length) await changeStore(d => { done.forEach(id => { if (d[id]) d[id].confirmSent = true; }); return d; }, "confirmations sent");
  } catch (e) { log("error", "תיבת ההזמנות: " + e.message); }
  finally { inboxBusy = false; }
}

/* ---------- Google Calendar sync (Apps Script web app; url+secret stored encrypted in data.enc.json, doc kind "gcal") ---------- */
let gcalState = "off", gcalHash = "", gcalAt = 0, gcalBusy = false;
async function gcalTick(force) {
  if (gcalBusy) return; gcalBusy = true;
  try {
    const docs = await readStore();
    const g = Object.values(docs).find(d => d && d.kind === "gcal" && d.url);
    if (!g) { gcalState = "off"; return; }
    const today = ymd(new Date()), biz = (CFG.biz && CFG.biz.name) || "אריאל";
    const items = Object.entries(docs).filter(([, a]) => live(a) && a.kind === "appt" && a.date && a.time && a.date >= today).map(([id, a]) => {
      const st = parseYmd(a.date); st.setMinutes(toMin(a.time)); const en = new Date(st.getTime() + (+a.dur || 30) * 60e3);
      return { id, title: "✂️ " + (a.name || "לקוח") + (a.note ? " · " + a.note : ""), start: st.toISOString(), end: en.toISOString(),
        desc: [a.phone ? "טלפון: " + pLocal(a.phone) : "", a.price ? "מחיר: " + a.price + " ₪" : "", a.source === "web" ? "נקבע באתר" : "נוסף בניהול"].filter(Boolean).join("\n"),
        loc: (CFG.biz && CFG.biz.area) || "" };
    }).sort((x, y) => x.id < y.id ? -1 : 1);
    const hash = JSON.stringify(items);
    if (!force && hash === gcalHash && Date.now() - gcalAt < 6 * 3600e3) return;
    const r = await fetch(g.url, { method: "POST", headers: { "Content-Type": "text/plain" }, body: JSON.stringify({ secret: g.secret, items }), redirect: "follow" });
    const j = await r.json().catch(() => ({}));
    if (!j.ok) { gcalState = "error"; log("error", "סנכרון יומן Google נכשל" + (j.error ? ": " + j.error : "")); return; }
    if (gcalState !== "ok" || j.made || j.removed) log("gcal", "יומן Google מסונכרן" + (j.made ? " · נוספו " + j.made : "") + (j.removed ? " · הוסרו " + j.removed : ""));
    gcalState = "ok"; gcalHash = hash; gcalAt = Date.now();
  } catch (e) { gcalState = "error"; log("error", "סנכרון יומן Google: " + e.message); }
  finally { gcalBusy = false; }
}

/* ---------- encrypted command box (cmds.json): lets Claude add/remove appointments and blocks ----------
   The bot keeps a private RSA key on the server and publishes only the public key (bot/cmd-pub.pem).
   Each item = RSA-OAEP(SHA-256)-wrapped AES-256-GCM key + iv + ciphertext; nothing readable is left in the repo. */
const CMD_KEY_FILE = path.join(__dirname, "cmd-key.pem");
let cmdPriv = null, cmdBusy = false;
async function cmdInit() {
  try {
    if (!fs.existsSync(CMD_KEY_FILE)) {
      const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
      fs.writeFileSync(CMD_KEY_FILE, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    }
    cmdPriv = createPrivateKey(fs.readFileSync(CMD_KEY_FILE, "utf8"));
    const pub = createPublicKey(cmdPriv).export({ type: "spki", format: "pem" });
    if ((await ghGet("bot/cmd-pub.pem")) !== pub) await ghPut("bot/cmd-pub.pem", pub, "command key");
  } catch (e) { log("error", "תיבת פקודות: " + e.message); }
}
function cmdOpen(it) {
  const k = privateDecrypt({ key: cmdPriv, padding: CC.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, Buffer.from(it.k, "base64"));
  const ct = Buffer.from(it.d, "base64"), d = createDecipheriv("aes-256-gcm", k, Buffer.from(it.iv, "base64"));
  d.setAuthTag(ct.subarray(ct.length - 16));
  return JSON.parse(Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]).toString("utf8"));
}
async function cmdTick() {
  if (cmdBusy || !cmdPriv) return;
  cmdBusy = true;
  try {
    const t = await ghGet("cmds.json"); if (!t) return;
    const box = JSON.parse(t); if (!Array.isArray(box.items) || !box.items.length) return;
    const cmds = [], res = [];
    for (const it of box.items) { try { cmds.push(cmdOpen(it)); } catch (e) { res.push({ ok: false, err: "decrypt" }); } }
    const okD = x => /^\d{4}-\d{2}-\d{2}$/.test(x || ""), okT = x => /^\d{2}:\d{2}$/.test(x || "");
    /* "admin": WhatsApp message to an admin phone only (never to clients) */
    for (const c of cmds.filter(c => c.op === "admin")) {
      const to = pLocal(String(c.to || "")), ok = adminPhones().map(pLocal).includes(to) && c.text;
      if (!ok) { res.push({ op: "admin", ok: false, err: "not an admin phone" }); continue; }
      try { await sendWA(to, String(c.text)); res.push({ op: "admin", ok: true }); } catch (e) { res.push({ op: "admin", ok: false, err: e.code || e.message }); }
    }
    /* "lookup": everything about one client (appointments, card, last WhatsApp messages), encrypted to the caller's one-time public key */
    for (const c of cmds.filter(c => c.op === "lookup")) {
      try {
        const ph = pLocal(String(c.phone || "")), docs = await readStore();
        const appts = Object.entries(docs).filter(([, a]) => a && a.kind === "appt" && a.phone && pLocal(a.phone) === ph).map(([id, a]) => Object.assign({ id }, a)).sort((x, y) => (x.date + x.time) < (y.date + y.time) ? -1 : 1);
        const ck = Object.keys(CHATS).find(k => k === ph || (CHATS[k].jid && pLocal("0" + CHATS[k].jid.split("@")[0].replace(/^972/, "")) === ph));
        const chat = ck ? (CHATS[ck].msgs || []).slice(-(+c.last || 40)) : [];
        const out = Buffer.from(JSON.stringify({ phone: ph, card: docs["c" + ph] || null, appts, chat }), "utf8");
        const k = randomBytes(32), iv = randomBytes(12), ci = createCipheriv("aes-256-gcm", k, iv);
        const ct = Buffer.concat([ci.update(out), ci.final(), ci.getAuthTag()]);
        res.push({ op: "lookup", ok: true, enc: { k: publicEncrypt({ key: String(c.pub), padding: CC.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, k).toString("base64"), iv: iv.toString("base64"), d: ct.toString("base64") } });
      } catch (e) { res.push({ op: "lookup", ok: false, err: e.message }); }
    }
    cmds.splice(0, cmds.length, ...cmds.filter(c => c.op !== "admin" && c.op !== "lookup"));
    /* "resetUser": new random password for one admin-panel user, sent only to the admin phone given in "to" */
    for (const c of cmds.filter(c => c.op === "resetUser")) {
      const user = String(c.user || "").trim().toLowerCase(), to = pLocal(String(c.to || ""));
      if (!/^[a-z0-9._-]{2,40}$/.test(user) || user === ADMIN_USER || user === "bot") { res.push({ op: "resetUser", ok: false, err: "user" }); continue; }
      if (!adminPhones().map(pLocal).includes(to)) { res.push({ op: "resetUser", ok: false, err: "not an admin phone" }); continue; }
      try {
        await readStore(); if (!dataKeyRaw) throw new Error("no data key");
        const abc = "abcdefghjkmnpqrstuvwxyz23456789", pass = Array.from({ length: 10 }, () => abc[randomInt(0, abc.length)]).join("");
        const salt = wc.getRandomValues(new Uint8Array(16)), iv = wc.getRandomValues(new Uint8Array(12));
        const ct = await wc.subtle.encrypt({ name: "AES-GCM", iv }, await deriveKey(pass, salt), dataKeyRaw);
        const wrapped = { salt: b64e(salt), iv: b64e(iv), ct: b64e(new Uint8Array(ct)) };
        await changeStore(d => { keysMap[user] = wrapped; return d; }, "admin user password reset");
        await sendWA(to, "🔑 סיסמה חדשה לניהול האתר\nמשתמש: " + user + "\nסיסמה: " + pass + "\n\nאחרי הכניסה אפשר להחליף אותה בלשונית כללי ← משתמשי ניהול.\nמומלץ למחוק את ההודעה הזו.");
        res.push({ op: "resetUser", ok: true, user });
      } catch (e) { res.push({ op: "resetUser", ok: false, err: e.code || e.message }); }
    }
    cmds.splice(0, cmds.length, ...cmds.filter(c => c.op !== "resetUser"));
    if (cmds.length) await changeStore(d => {
      let ch = false;
      cmds.forEach((c, i) => {
        if (c.op === "appt" || c.op === "block") {
          if (!okD(c.date) || !okT(c.time)) { res.push({ op: c.op, ok: false, err: "date/time" }); return; }
          const id = "c" + Date.now().toString(36) + i;
          const r = { kind: c.op, date: c.date, time: c.time, dur: Math.max(5, +c.dur || 30), name: String(c.name || "").trim(), phone: String(c.phone || "").trim(), note: String(c.note || "").trim(), created: Date.now(), by: "claude" };
          if (c.op === "appt" && c.price) r.price = +c.price || 0;
          if (c.op === "appt" && c.noClientMsg) r.confirmSent = true;
          d[id] = r; ch = true; res.push({ op: c.op, id, date: c.date, time: c.time, ok: true });
        } else if (c.op === "del") {
          const ids = c.id ? [c.id] : Object.keys(d).filter(k => live(d[k]) && d[k].date === c.date && d[k].time === c.time && (!c.kind || d[k].kind === c.kind));
          ids.filter(k => d[k]).forEach(k => {
            const a = d[k];
            if (a.kind === "appt" && a.phone && !c.quiet) { d[k] = Object.assign({}, a, { status: "cancelled", cancelledAt: Date.now(), cancelledBy: "admin", cancelNotified: false }); }
            else delete d[k];
            ch = true; res.push({ op: "del", id: k, ok: true });
          });
          if (!ids.length) res.push({ op: "del", ok: false, err: "not found" });
        } else if (c.op === "campaignCount") {
          res.push({ op: "campaignCount", ok: true, before: c.before, count: campaignPick(d, { id: "_dry", before: c.before, recentDays: c.recentDays || 14 }).length });
        } else if (c.op === "stats") {
          const ph = new Set(); let ok = 0, okSite = 0, okWa = 0, out = 0, wb = 0, asked = 0;
          Object.values(d).forEach(a => { if (a && a.kind === "appt" && a.phone && phoneOk(pLocal(a.phone))) ph.add(pLocal(a.phone)); });
          Object.values(d).forEach(a => { if (!a || a.kind !== "client") return; if (a.marketingOk) { ok++; if (a.marketingVia === "site") okSite++; else if (a.marketingVia === "whatsapp") okWa++; } if (a.optOut) out++; if (a.winbackAt) wb++; if (a.consentAskedAt) asked++; });
          res.push({ op: "stats", ok: true, clients: ph.size, consent: ok, viaSite: okSite, viaWhatsapp: okWa, consentAsked: asked, optOut: out, winbackSent: wb });
        } else if (c.op === "linktest") {
          const ph = pLocal(String(c.phone || "0536670760")), L = rsvpLinks({ test: true, phone: ph });
          sendWA(ph, "תזכורת מ" + ((CFG.biz && CFG.biz.name) || "המספרה") + " ✂️\n📅 יש לך תור מחר ב-18:30" + fill(RSVP_BLOCK, L))
            .then(() => log("booking", "תזכורת עם קישורים (ניסיון) נשלחה ל-" + ph)).catch(e => log("error", "תזכורת קישורים נכשלה: " + e.message));
          res.push({ op: "linktest", phone: ph, ok: true });
        } else if (c.op === "polltest") {
          const ph = pLocal(String(c.phone || "0536670760"));
          sendPoll(ph, String(c.text || ("תזכורת מ" + ((CFG.biz && CFG.biz.name) || "המספרה") + ": יש לך תור מחר ב-18:30.\nמגיעים?")), { test: true })
            .then(() => log("booking", "סקר ניסיון נשלח ל-" + ph)).catch(e => log("error", "סקר ניסיון נכשל: " + e.message));
          res.push({ op: "polltest", phone: ph, ok: true });
        } else res.push({ op: c.op, ok: false, err: "unknown op" });
      });
      return ch ? d : null;
    }, "claude command");
    await ghPut("cmds.json", JSON.stringify({ items: [], last: { at: new Date().toISOString(), res } }), "command done");
    log("booking", "פקודות בוצעו: " + res.map(r => (r.op || "?") + (r.ok ? "✓" : "✗")).join(" "));
  } catch (e) { log("error", "תיבת פקודות: " + e.message); }
  finally { cmdBusy = false; }
}

/* ---------- public address: free cloudflared tunnel, written into config.json ---------- */
let tunnelUrl = PUBLIC_URL || null;
async function publishUrl(u) {
  await updateFile("config.json", readConfig, writeConfig, c => { c.botUrl = u; c.botAt = Date.now(); return c; }, "bot address");
  log("tunnel", "כתובת הבוט פורסמה: " + u);
}
function startTunnel() {
  const bin = process.env.CLOUDFLARED || "cloudflared";
  const cf = spawn(bin, ["tunnel", "--no-autoupdate", "--url", "http://localhost:" + PORT], { stdio: ["ignore", "pipe", "pipe"] });
  const onData = d => {
    const m = String(d).match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/);
    if (m && m[0] !== tunnelUrl) { tunnelUrl = m[0]; publishUrl(tunnelUrl).catch(e => log("error", "פרסום הכתובת נכשל: " + e.message)); }
  };
  cf.stdout.on("data", onData); cf.stderr.on("data", onData);
  cf.on("error", () => { log("error", "cloudflared לא מותקן. התקן עם: brew install cloudflared"); });
  cf.on("exit", c => { log("tunnel", "המנהרה נסגרה (" + c + "), פותח מחדש…"); setTimeout(startTunnel, 5000); });
}

/* ---------- status announcements (to the server owner): before stop/restart, on start, on reconnect ---------- */
const STATUS_PHONES = devPhones();
let wasOpenOnce = false, droppedAt = 0, byeSent = false;
const hm = () => new Date().toLocaleTimeString("he-IL", { hour: "2-digit", minute: "2-digit", timeZone: "Asia/Jerusalem" });
const botName = () => { try { return vars({}).biz || "הבוט"; } catch { return "הבוט"; } };
const sessFresh = new Set();
/* after a restart the encryption session with the owner's phone can be out of sync ("waiting for this message"): rebuild it once per run before the first status message */
async function freshSession(x) {
  if (sessFresh.has(x) || !sock || typeof sock.assertSessions !== "function") return; sessFresh.add(x);
  try { const [r] = await sock.onWhatsApp(pIntl(x)); if (r && r.exists) await sock.assertSessions([r.jid], true); } catch (e) { log("error", "רענון הצפנה: " + e.message); }
}
async function statusSend(text) { for (const x of STATUS_PHONES) { try { await freshSession(x); await sendWA(x, text); } catch (e) { log("error", "הודעת סטטוס נכשלה: " + e.message); } } }
function statusOpen() {
  if (!wasOpenOnce) { wasOpenOnce = true; setTimeout(() => statusSend("▶️ הבוט של " + botName() + " הופעל ומחובר · " + hm()), 4000); return; }
  if (droppedAt) { const m = Math.max(1, Math.round((Date.now() - droppedAt) / 60000)); droppedAt = 0; if (m >= 2) setTimeout(() => statusSend("🟢 הבוט של " + botName() + " חזר להיות מחובר · " + hm() + " (מנותק " + m + " דק׳)"), 4000); }
}
async function statusBye(kind) {
  if (byeSent || waState !== "open") return false; byeSent = true;
  await statusSend((kind === "stop" ? "⏸️ הבוט של " + botName() + " נעצר עכשיו" : "🔄 הבוט של " + botName() + " מופעל מחדש, חוזר בעוד דקה") + " · " + hm());
  return true;
}
for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, async () => { try { await Promise.race([statusBye(fs.existsSync(path.join(__dirname, ".stopping")) ? "stop" : "restart"), new Promise(r => setTimeout(r, 1200))]); } catch {} try { fs.rmSync(path.join(__dirname, ".stopping"), { force: true }); } catch {} saveSent(); process.exit(0); });

/* ---------- go ---------- */
(async () => {
  try { CFG = await readConfig(); await readStore(); }
  catch (e) {
    console.error(e.status === 401 || e.status === 403 ? "מפתח GitHub לא תקין." : e.name === "OperationError" ? "ADMIN_USER / ADMIN_PASSWORD לא תואמים למשתמש ניהול באתר." : "שגיאה: " + e.message);
    process.exit(1);
  }
  server.listen(PORT, "127.0.0.1", () => log("server", "השרת פועל על פורט " + PORT));
  if (PUBLIC_URL) publishUrl(PUBLIC_URL).catch(e => log("error", e.message)); else startTunnel();
  startWA();
  setInterval(reminderTick, 60e3);
  setInterval(dlvFlush, 3 * 60e3);
  setInterval(journeyTick, 2 * 60e3);
  setTimeout(() => chatBackupTick(true), 90e3); setInterval(() => chatBackupTick(false), 30 * 60e3);
  setInterval(() => gcalTick(false), 60e3);
  setInterval(winbackTick, 60e3);
  cmdInit().then(() => { setTimeout(cmdTick, 15e3); setInterval(cmdTick, 60e3); });
  setInterval(openRemindTick, 60e3);
  setInterval(reviewAskTick, 2 * 60e3);
  setInterval(unconfirmedTick, 5 * 60e3);
  setInterval(inboxTick, 45e3); setTimeout(inboxTick, 5000); setTimeout(() => gcalTick(true), 8000);
  setInterval(() => { for (const [k, v] of OTP) if (v.exp < Date.now()) OTP.delete(k); }, 10 * 60e3);
})();
