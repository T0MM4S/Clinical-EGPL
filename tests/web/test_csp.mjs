import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

// An independent second implementation of the hash computation: nothing here calls the Python build code.
const html = readFileSync(fileURLToPath(new URL("../../web/index.html", import.meta.url)), "utf8");
const sha = (text) => "sha256-" + createHash("sha256").update(text, "utf8").digest("base64");

const metaMatch = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]*)">/);
const policy = metaMatch ? metaMatch[1] : "";
const directives = Object.fromEntries(policy.split(";").map((d) => { const [n, ...v] = d.trim().split(/\s+/); return [n, v]; }));

const blocks = [...html.matchAll(/<(script|style)\b([^>]*)>([\s\S]*?)<\/\1>/gi)]
  .map((m) => ({ tag: m[1].toLowerCase(), attrs: m[2], text: m[3] }));
const typeOf = (attrs) => { const t = attrs.match(/\btype\s*=\s*"([^"]*)"/i); return t ? t[1].trim().toLowerCase() : ""; };
const isExecutable = (b) => b.tag === "script" && !/\bsrc\s*=/i.test(b.attrs) && ["", "text/javascript", "application/javascript", "module"].includes(typeOf(b.attrs));
const outsideData = html.replace(/<script id="bundle-data" type="application\/json">[\s\S]*?<\/script>/, "");

test("the policy meta tag exists and precedes the first script, stylesheet link and the data block", () => {
  assert.ok(metaMatch, "no CSP meta tag");
  const at = html.indexOf("Content-Security-Policy");
  assert.ok(html.indexOf('<meta charset="utf-8">') < at);
  assert.ok(at < html.indexOf("<script"));
  assert.ok(at < html.indexOf("<link"));
  assert.equal(html.split("Content-Security-Policy").length - 1, 1);
});

test("every locked directive is present exactly, and nothing else is", () => {
  assert.deepEqual(Object.keys(directives).sort(),
    ["base-uri", "connect-src", "default-src", "form-action", "img-src", "object-src", "script-src", "style-src"]);
  for (const d of ["default-src", "connect-src", "base-uri", "form-action", "object-src"]) assert.deepEqual(directives[d], ["'none'"], d);
  assert.deepEqual(directives["img-src"], ["'self'", "data:"]);
});

test("'self' stays in script-src and style-src; unsafe-inline and unsafe-eval appear nowhere", () => {
  assert.ok(directives["script-src"].includes("'self'"));
  assert.ok(directives["style-src"].includes("'self'"));
  assert.ok(!/unsafe-inline|unsafe-eval/.test(html));
});

test("every inline executable script and style has a hash in the policy, and every hash has a block", () => {
  const want = (pred) => blocks.filter(pred).map((b) => `'${sha(b.text)}'`).sort();
  const have = (d) => directives[d].filter((v) => v.startsWith("'sha256-")).sort();
  assert.deepEqual(have("script-src"), want(isExecutable));
  assert.deepEqual(have("style-src"), want((b) => b.tag === "style"));
});

test("the bundle-data block is JSON, not executable, and not hashed", () => {
  const data = blocks.filter((b) => /\bid\s*=\s*"bundle-data"/.test(b.attrs));
  assert.equal(data.length, 1);
  assert.equal(typeOf(data[0].attrs), "application/json");
  assert.equal(isExecutable(data[0]), false);
  assert.ok(!policy.includes(sha(data[0].text)));
});

test("the page loads its own files by relative path, from the same origin", () => {
  const srcs = [...html.matchAll(/<script\b[^>]*\bsrc="([^"]*)"/g)].map((m) => m[1]);
  assert.deepEqual(srcs, ["state.js", "skeleton.js", "chain.js", "alerts.js", "app.js"]);
  assert.ok(/<link rel="stylesheet" href="style\.css">/.test(html));
  assert.ok(![...srcs, "style.css"].some((u) => /^(?:[a-z]+:)?\/\//i.test(u)));
});

test("no tag has an inline event handler, a javascript: URL or a style attribute", () => {
  assert.ok(!/<[^>]*\son[a-z]+\s*=/i.test(outsideData), "inline handler");
  assert.ok(!/javascript:/i.test(outsideData), "javascript: URL");
  assert.ok(!/<[^>]*\sstyle\s*=/i.test(outsideData), "style attribute");
});
