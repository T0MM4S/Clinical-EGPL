// Usage: node scripts/parity_cli.mjs <log.jsonl> [checkpoint.json]
// Prints {chain, anchor}: web/chain.js's verdicts on the log (and on the checkpoint, or "missing" when no path is
// given). The dev public key is read from keys/dev the same way scripts/build_web_demo.py embeds it, so
// tests/test_web_chain_parity.py can compare every field with the Python verdicts.
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Chain from "../web/chain.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const pem = readFileSync(join(root, "keys", "dev", "INSECURE-ec-p256-public.pem"), "utf8");
const spki = pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
const signer = await Chain.importSigner({ key_id: "dev-ec-p256-01", public_key_spki_base64: spki });

const records = readFileSync(process.argv[2], "utf8").split("\n").filter((l) => l.trim() !== "").map((l) => JSON.parse(l));
let checkpoint = null;
if (process.argv[3] && existsSync(process.argv[3])) {
  try { checkpoint = JSON.parse(readFileSync(process.argv[3], "utf8")); } catch { checkpoint = "unreadable"; }
}
console.log(JSON.stringify({
  chain: await Chain.verifyChain(records, signer),
  anchor: await Chain.verifyCheckpoint(records, checkpoint, signer),
}));
