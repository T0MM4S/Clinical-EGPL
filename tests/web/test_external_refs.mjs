import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { findExternalReferences, localAssets } from "../../scripts/check_external_refs.mjs";
import { WEB_DIR } from "./helpers.mjs";

const page = readFileSync(join(WEB_DIR, "index.html"), "utf8");

test("the shipped page and every local asset it loads have zero external references", () => {
  assert.deepEqual(findExternalReferences(page), []);
  const assets = localAssets(page);
  assert.ok(assets.length >= 6, "expected the page's own scripts and stylesheet");
  for (const rel of assets) {
    assert.deepEqual(findExternalReferences(readFileSync(join(WEB_DIR, rel), "utf8")), [], rel);
  }
});

test("relative script and link tags are allowed", () => {
  assert.deepEqual(findExternalReferences('<script src="app.js"></script><link rel="stylesheet" href="style.css">'), []);
  assert.deepEqual(findExternalReferences('<link rel="icon" href="data:,">'), []);
});

test("absolute and protocol-relative sources are flagged", () => {
  assert.ok(findExternalReferences('<script src="https://cdn.example/x.js"></script>').length > 0);
  assert.ok(findExternalReferences('<link href="//cdn.example/x.css" rel="stylesheet">').length > 0);
  assert.ok(findExternalReferences('<img src="http://x.example/a.png">').length > 0);
});

test("network APIs and css imports are flagged", () => {
  for (const snippet of [
    "<script>fetch('x')</script>", "<script>new XMLHttpRequest()</script>", "<script>new WebSocket('x')</script>",
    "<script>navigator.sendBeacon('x')</script>", "<style>@import 'a.css';</style>",
    "<style>a{background:url(https://x.example/a.png)}</style>", "<script>import('./x.js')</script>",
  ]) assert.ok(findExternalReferences(snippet).length > 0, snippet);
});

test("the bundle-data block is ignored, so data containing URLs or fetch( does not trip the check", () => {
  const html = '<script id="bundle-data" type="application/json">{"note":"see https://example.org fetch(x)"}</script><p>ok</p>';
  assert.deepEqual(findExternalReferences(html), []);
});

test("text outside the bundle block is still scanned", () => {
  const html = '<script id="bundle-data" type="application/json">{}</script><p>visit https://example.org</p>';
  assert.ok(findExternalReferences(html).length > 0);
});
