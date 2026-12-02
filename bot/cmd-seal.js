// Usage: node bot/cmd-seal.js '<json command>' ['<json command>' ...]  -> prints cmds.json content
// Encrypts each command with the bot's public key (bot/cmd-pub.pem). Only the bot server can read them.
const fs = require("node:fs"), path = require("node:path");
const { publicEncrypt, randomBytes, createCipheriv, constants: CC } = require("node:crypto");
const pub = fs.readFileSync(process.env.CMD_PUB || path.join(__dirname, "cmd-pub.pem"), "utf8");
const items = process.argv.slice(2).map(s => {
  const k = randomBytes(32), iv = randomBytes(12), c = createCipheriv("aes-256-gcm", k, iv);
  const ct = Buffer.concat([c.update(JSON.stringify(JSON.parse(s)), "utf8"), c.final(), c.getAuthTag()]);
  return { k: publicEncrypt({ key: pub, padding: CC.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, k).toString("base64"), iv: iv.toString("base64"), d: ct.toString("base64") };
});
process.stdout.write(JSON.stringify({ items }));
