// Shared by every .mjs test: read the data embedded in web/index.html, exactly as the page itself sees it.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
export const WEB_DIR = join(HERE, "..", "..", "web");
const BLOCK = /<script id="bundle-data" type="application\/json">([\s\S]*?)<\/script>/;

export function loadEmbeddedBundle() {
  const html = readFileSync(join(WEB_DIR, "index.html"), "utf8");
  const m = BLOCK.exec(html);
  if (!m) throw new Error("web/index.html has no bundle-data block; run scripts/build_web_demo.py");
  return JSON.parse(m[1]);
}

// One scenario's six checkpoints, keyed "01_extract" .. "06_report".
export function loadEmbeddedScenario(name) {
  const s = loadEmbeddedBundle().scenarios[name];
  if (!s) throw new Error(`scenario not embedded: ${name}`);
  return s;
}

// The fixed known-good record and its Python-computed hash (added to the bundle by Task 3).
export function loadEmbeddedFixture() {
  const f = loadEmbeddedBundle().parity_fixture;
  if (!f) throw new Error("bundle has no parity_fixture");
  return f;
}

export function loadRuleCatalog() {
  return loadEmbeddedBundle().rule_catalog;
}

// The embedded checkpoint that anchors one scenario's audit log (written by src/anchor.py).
export function loadEmbeddedCheckpoint(name) {
  return loadEmbeddedScenario(name).chain_checkpoint;
}

// The public verify key block the build script embeds ({key_id, public_key_spki_base64, ...}).
export function loadSigningBlock() {
  const b = loadEmbeddedBundle().signing;
  if (!b) throw new Error("bundle has no signing block");
  return b;
}
