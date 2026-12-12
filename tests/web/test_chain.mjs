import test from "node:test";
import assert from "node:assert/strict";
import Chain from "../../web/chain.js";
import { loadEmbeddedFixture, loadEmbeddedScenario } from "./helpers.mjs";

const SCENARIOS = ["clean_catch", "adl_near_miss", "insider_breach", "audit_tamper", "log_truncation", "camera_freeze"];
const expectedOf = (name) => {
  const hc = loadEmbeddedScenario(name)["04_audit"].hash_chain;
  return { valid: hc.valid, verifiedCount: hc.verified_count, brokenAtEventId: hc.broken_at_event_id };
};
const eventsOf = (name) => loadEmbeddedScenario(name)["04_audit"].events;

// (a) Cross-language parity: the hash below was computed by Python's src.audit._record_hash.
test("parity: JS hash of the Python fixture equals the Python hash", async () => {
  const fx = loadEmbeddedFixture();
  assert.equal(fx.record.prev_hash, Chain.GENESIS);
  assert.equal(await Chain.recordHash(fx.record), fx.record_hash);
  assert.equal(await Chain.recordHash(fx.record, fx.record.prev_hash), fx.record_hash);
});

// (b) Real data: JS verification agrees with Python's stored checkpoint verdict.
for (const name of SCENARIOS) {
  test(`verifyChain matches the Python checkpoint for ${name}`, async () => {
    assert.deepEqual(await Chain.verifyChain(eventsOf(name)), expectedOf(name));
  });
}

test("audit_tamper breaks at index 30, found by the JS code", async () => {
  const events = eventsOf("audit_tamper");
  const r = await Chain.verifyChain(events);
  assert.equal(r.valid, false);
  assert.equal(r.verifiedCount, 30);
  assert.equal(r.brokenAtEventId, events[30].event_id);
});

// (c) Tamper simulation.
test("simulateTamper returns a copy, leaves the original valid, and is detected", async () => {
  const orig = eventsOf("clean_catch");
  const snapshot = JSON.stringify(orig);
  const target = orig[10];
  const out = Chain.simulateTamper(orig, target.event_id, "actor_id", "u-forged-00");
  assert.notEqual(out, orig);
  assert.equal(JSON.stringify(orig), snapshot);
  assert.deepEqual(await Chain.verifyChain(orig), expectedOf("clean_catch"));
  assert.equal((await Chain.verifyChain(orig)).valid, true);
  const r = await Chain.verifyChain(out);
  assert.deepEqual(r, { valid: false, verifiedCount: 10, brokenAtEventId: target.event_id });
  out.forEach((rec, i) => {
    assert.notEqual(rec, orig[i]);
    if (i === 10) {
      assert.equal(rec.actor_id, "u-forged-00");
      assert.deepEqual({ ...rec, actor_id: target.actor_id }, target);
    } else assert.deepEqual(rec, orig[i]);
  });
});

test("simulateTamper rejects unknown ids and hash fields", () => {
  const orig = eventsOf("clean_catch");
  assert.throws(() => Chain.simulateTamper(orig, "nope", "actor_id", "x"));
  assert.throws(() => Chain.simulateTamper(orig, orig[0].event_id, "prev_hash", "x"));
  assert.throws(() => Chain.simulateTamper(orig, orig[0].event_id, "record_hash", "x"));
  assert.throws(() => Chain.simulateTamper(orig, orig[0].event_id, "not_a_field", "x"));
});

// (d) Fail-closed cases.
test("empty array is valid with 0 records", async () => {
  assert.deepEqual(await Chain.verifyChain([]), { valid: true, verifiedCount: 0, brokenAtEventId: null });
});

test("missing record_hash fails closed", async () => {
  const recs = eventsOf("clean_catch").map((r) => ({ ...r }));
  delete recs[3].record_hash;
  assert.deepEqual(await Chain.verifyChain(recs),
    { valid: false, verifiedCount: 3, brokenAtEventId: recs[3].event_id });
});

test("null prev_hash fails closed", async () => {
  const recs = eventsOf("clean_catch").map((r) => ({ ...r }));
  recs[0].prev_hash = null;
  assert.deepEqual(await Chain.verifyChain(recs),
    { valid: false, verifiedCount: 0, brokenAtEventId: recs[0].event_id });
});

test("record without event_id reports null", async () => {
  const r = { ...eventsOf("clean_catch")[0] };
  delete r.event_id;
  assert.deepEqual(await Chain.verifyChain([r]), { valid: false, verifiedCount: 0, brokenAtEventId: null });
});

test("malformed elements fail closed at their position", async () => {
  const good = eventsOf("clean_catch");
  for (const bad of [null, [], 7, "x", undefined]) {
    const recs = [good[0], bad, good[2]];
    assert.deepEqual(await Chain.verifyChain(recs), { valid: false, verifiedCount: 1, brokenAtEventId: null });
  }
});

// (e) canonicalize.
test("canonicalize sorts keys and drops the two hash fields", () => {
  assert.equal(Chain.canonicalize({ b: "1", a: null, prev_hash: "p", record_hash: "r" }), '{"a":null,"b":"1"}');
});

test("canonicalize sorts by code point", () => {
  assert.equal(Chain.canonicalize({ b: "1", B: "2", "_": "3", a: "4" }), '{"B":"2","_":"3","a":"4","b":"1"}');
});

test("canonicalize does not escape non-ASCII and escapes the JSON specials", () => {
  assert.equal(Chain.canonicalize({ k: "é中" }), '{"k":"é中"}');
  assert.equal(Chain.canonicalize({ k: 'a"b\\c\nd\re\tf\bg\fh' }), '{"k":"a\\"b\\\\c\\nd\\re\\tf\\bg\\fh"}');
  assert.equal(Chain.canonicalize({ k: "\u0000\u001f\u007f" }), '{"k":"\\u0000\\u001f\u007f"}');
  assert.equal(Chain.canonicalize({ k: "😀" }), '{"k":"😀"}');
});

test("canonicalize accepts safe integers and writes them like Python json.dumps", () => {
  assert.equal(Chain.canonicalize({ seq: 1 }), '{"seq":1}');
  assert.equal(Chain.canonicalize({ seq: 0, n: -7 }), '{"n":-7,"seq":0}');
  assert.equal(Chain.canonicalize({ seq: Number.MAX_SAFE_INTEGER }), '{"seq":9007199254740991}');
  assert.equal(Chain.canonicalize({ seq: -0 }), '{"seq":0}');
});

test("canonicalize refuses floats, unsafe integers, booleans, objects, arrays and undefined", () => {
  for (const v of [1.5, 2 ** 53, -(2 ** 53), NaN, Infinity, true, false, {}, [], undefined]) {
    assert.throws(() => Chain.canonicalize({ k: v }), TypeError);
  }
});

test("canonicalize leaves out prev_hash, record_hash and signature, and keeps key_id and seq", () => {
  const rec = { key_id: "k1", seq: 3, a: "x", prev_hash: "p", record_hash: "r", signature: "s" };
  assert.equal(Chain.canonicalize(rec), '{"a":"x","key_id":"k1","seq":3}');
});

// (f) cryptoAvailable.
test("cryptoAvailable", () => {
  assert.equal(Chain.cryptoAvailable().ok, true);
  assert.equal(Chain.cryptoAvailable({ crypto: { subtle: {} } }).ok, true);
  for (const env of [{ isSecureContext: false, crypto: { subtle: {} } }, { isSecureContext: true, crypto: {} }, {}]) {
    const r = Chain.cryptoAvailable(env);
    assert.equal(r.ok, false);
    assert.ok(r.hint.includes("python -m http.server 8000 -d web"));
    assert.ok(r.hint.includes("GitHub Pages"));
  }
});

test("GENESIS is 64 zeros", () => assert.equal(Chain.GENESIS, "0".repeat(64)));
