// Mechanical network-isolation check for the static demo.
//   node scripts/check_external_refs.mjs            scans web/index.html and every local asset it references
//   findExternalReferences(html) -> string[]        one human-readable finding per problem; [] means clean
// The embedded bundle-data block is stripped first: it is data, and it legitimately contains text such as URLs.
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const BUNDLE = /<script\s+id="bundle-data"[^>]*>[\s\S]*?<\/script>/g;
const ABSOLUTE = /^\s*(?:[a-z][a-z0-9+.-]*:|\/\/)/i; // any scheme or protocol-relative, except data: below
const ATTR = /\b(src|href|action|poster|srcset|data|formaction)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;

const PATTERNS = [
  [/\bfetch\s*\(/, "fetch("],
  [/\bXMLHttpRequest\b/, "XMLHttpRequest"],
  [/\bWebSocket\b/, "WebSocket"],
  [/\bEventSource\b/, "EventSource"],
  [/\bsendBeacon\b/, "sendBeacon"],
  [/\bimportScripts\s*\(/, "importScripts("],
  [/@import\b/, "@import"],
  [/\burl\(\s*["']?\s*(?:[a-z][a-z0-9+.-]*:|\/\/)(?!\s*(?:data:|#))/i, "url() with an absolute address"],
  [/\bimport\s*\(/, "dynamic import("],
  [/https?:\/\//i, "http(s):// address"],
  [/(?:^|[^:\w])\/\/[a-z0-9-]+\.[a-z]{2,}/i, "protocol-relative address"],
];

export function findExternalReferences(html) {
  const text = String(html).replace(BUNDLE, "");
  const found = [];
  let m;
  ATTR.lastIndex = 0;
  while ((m = ATTR.exec(text))) {
    const value = (m[2] ?? m[3] ?? m[4] ?? "").trim();
    if (!value || /^data:/i.test(value) || value.startsWith("#")) continue;
    if (ABSOLUTE.test(value)) found.push(`${m[1]}="${value}" is not a local path`);
  }
  for (const [re, label] of PATTERNS) if (re.test(text)) found.push(`found ${label}`);
  return [...new Set(found)];
}

// Local files referenced by <script src> and <link href>.
export function localAssets(html) {
  const text = String(html).replace(BUNDLE, "");
  const out = [];
  const re = /<(?:script[^>]*\ssrc|link[^>]*\shref)\s*=\s*"([^"]+)"/gi;
  let m;
  while ((m = re.exec(text))) if (!ABSOLUTE.test(m[1]) && !/^data:/i.test(m[1])) out.push(m[1]);
  return out;
}

function main() {
  const webDir = join(dirname(fileURLToPath(import.meta.url)), "..", "web");
  const page = readFileSync(join(webDir, "index.html"), "utf8");
  let problems = 0;
  const check = (name, body) => {
    const hits = findExternalReferences(body);
    for (const h of hits) console.error(`${name}: ${h}`);
    problems += hits.length;
  };
  check("index.html", page);
  for (const rel of localAssets(page)) check(rel, readFileSync(resolve(webDir, rel), "utf8"));
  if (problems) { console.error(`${problems} external reference(s) found`); process.exit(1); }
  console.log(`no external references in index.html and ${localAssets(page).length} local assets`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
