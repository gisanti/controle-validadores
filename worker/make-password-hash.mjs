import { randomBytes, pbkdf2Sync } from "node:crypto";
import { createInterface } from "node:readline/promises";
import { stdin, stdout } from "node:process";
const rl = createInterface({ input: stdin, output: stdout });
const password = await rl.question("Nova senha para analista01 (mínimo 14 caracteres): ");
rl.close();
if (password.length < 14) { console.error("Use pelo menos 14 caracteres."); process.exit(1); }
const salt = randomBytes(16);
const hash = pbkdf2Sync(password, salt, 310000, 32, "sha256");
console.log("\nCopie este valor para o Secret PASSWORD_HASH no Cloudflare:\n");
console.log(salt.toString("hex") + ":" + hash.toString("hex"));
