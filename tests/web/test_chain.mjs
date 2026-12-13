import test from "node:test";
import assert from "node:assert/strict";
import Chain from "../../web/chain.js";
import { loadEmbeddedCheckpoint, loadEmbeddedFixture, loadEmbeddedScenario, loadSigningBlock } from "./helpers.mjs";

const SCENARIOS = ["clean_catch", "adl_near_miss", "insider_breach", "audit_tamper", "log_truncation", "camera_freeze", "kill_chain"];
const signer = await Chain.importSigner(loadSigningBlock());
const expectedOf = (name) => {
  const hc = loadEmbeddedScenario(name)["04_audit"].hash_chain;
  return {
    valid: hc.valid, verifiedCount: hc.verified_count, brokenAtEventId: hc.broken_at_event_id,
    seqOk: hc.seq_ok, signaturesValid: hc.signatures_valid, firstBadSeq: hc.first_bad_seq,
    firstBadSignatureEventId: hc.first_bad_signature_event_id,
  };
};
const eventsOf = (name) => loadEmbeddedScenario(name)["04_audit"].events;
const verify = (recs) => Chain.verifyChain(recs, signer);
const anchorOf = (name) => loadEmbeddedScenario(name)["04_audit"].anchor;
const copy = (recs) => recs.map((r) => ({ ...r }));
const SIX_OK = { valid: true, seqOk: true, signaturesValid: true, firstBadSeq: null, firstBadSignatureEventId: null };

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
    assert.deepEqual(await verify(eventsOf(name)), expectedOf(name));
  });
}

test("audit_tamper breaks at index 30, found by the JS code", async () => {
  const events = eventsOf("audit_tamper");
  const r = await verify(events);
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
  assert.deepEqual(await verify(orig), expectedOf("clean_catch"));
  assert.equal((await verify(orig)).valid, true);
  const r = await verify(out);
  assert.deepEqual(r, { valid: false, verifiedCount: 10, brokenAtEventId: target.event_id, seqOk: true,
    signaturesValid: false, firstBadSeq: null, firstBadSignatureEventId: target.event_id });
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
  assert.deepEqual(await verify([]), { valid: true, verifiedCount: 0, brokenAtEventId: null, seqOk: true,
    signaturesValid: true, firstBadSeq: null, firstBadSignatureEventId: null });
});

test("missing record_hash fails closed", async () => {
  const recs = eventsOf("clean_catch").map((r) => ({ ...r }));
  delete recs[3].record_hash;
  const r = await verify(recs);
  assert.deepEqual([r.valid, r.verifiedCount, r.brokenAtEventId], [false, 3, recs[3].event_id]);
});

test("null prev_hash fails closed", async () => {
  const recs = eventsOf("clean_catch").map((r) => ({ ...r }));
  recs[0].prev_hash = null;
  const r = await verify(recs);
  assert.deepEqual([r.valid, r.verifiedCount, r.brokenAtEventId], [false, 0, recs[0].event_id]);
});

test("record without event_id reports null", async () => {
  const r = { ...eventsOf("clean_catch")[0] };
  delete r.event_id;
  const v = await verify([r]);
  assert.deepEqual([v.valid, v.verifiedCount, v.brokenAtEventId], [false, 0, null]);
});

test("malformed elements fail closed at their position", async () => {
  const good = eventsOf("clean_catch");
  for (const bad of [null, [], 7, "x", undefined]) {
    const recs = [good[0], bad, good[2]];
    const v = await verify(recs);
    assert.deepEqual([v.valid, v.verifiedCount, v.brokenAtEventId, v.seqOk, v.signaturesValid], [false, 1, null, false, false]);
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

// (g) Signatures, sequence numbers, anchoring. Every verdict is compared with what Python stored.
test("importSigner builds a verify-only P-256 key for the dev key id", () => {
  assert.equal(signer.keyId, "dev-ec-p256-01");
  assert.equal(signer.publicKey.type, "public");
  assert.deepEqual(signer.publicKey.usages, ["verify"]);
  assert.equal(signer.publicKey.algorithm.namedCurve, "P-256");
});

test("the five intact scenarios verify fully; audit_tamper and kill_chain fail on hashes and signatures only", async () => {
  for (const name of SCENARIOS) {
    const r = await verify(eventsOf(name));
    if (name === "audit_tamper") {
      assert.equal(r.valid, false);
      assert.equal(r.seqOk, true);
      assert.equal(r.signaturesValid, false);
      assert.equal(r.verifiedCount, 30);
    } else if (name === "kill_chain") {            // the edited record is the LAST one (index 63 of 64)
      assert.equal(r.valid, false);
      assert.equal(r.seqOk, true);
      assert.equal(r.signaturesValid, false);
      assert.equal(r.verifiedCount, 63);
      assert.equal(r.brokenAtEventId, "evt-kill-chain-cover-up");
      assert.equal(r.firstBadSignatureEventId, "evt-kill-chain-cover-up");
    } else assert.deepEqual({ ...r, verifiedCount: 0, brokenAtEventId: null }, { ...SIX_OK, verifiedCount: 0, brokenAtEventId: null });
  }
});

test("a log with no signer fails closed on signatures", async () => {
  const r = await Chain.verifyChain(eventsOf("clean_catch"));
  assert.equal(r.valid, false);
  assert.equal(r.signaturesValid, false);
  assert.equal(r.brokenAtEventId, null);
});

test("signature checks: flipped bit, wrong key_id, DER form, uppercase and missing all fail", async () => {
  const base = eventsOf("clean_catch");
  const flip = copy(base); flip[5].signature = (flip[5].signature[0] === "0" ? "1" : "0") + flip[5].signature.slice(1);
  const kid = copy(base); kid[5].key_id = "someone-else";
  const upper = copy(base); upper[5].signature = upper[5].signature.toUpperCase();
  const gone = copy(base); delete gone[5].signature;
  const short = copy(base); short[5].signature = short[5].signature.slice(2);
  for (const recs of [flip, upper, gone, short]) {
    const r = await verify(recs);
    assert.equal(r.valid, false);
    assert.equal(r.firstBadSignatureEventId, recs[5].event_id);
    assert.equal(r.seqOk, true);
  }
  const r = await verify(kid);   // key_id is hashed, so the hash breaks too
  assert.equal(r.valid, false);
  assert.equal(r.signaturesValid, false);
  assert.equal(r.firstBadSignatureEventId, kid[5].event_id);
});

test("sequence numbers: a deleted interior record reports the expected seq", async () => {
  const recs = eventsOf("clean_catch").filter((_, i) => i !== 12);
  const r = await verify(recs);
  assert.equal(r.valid, false);
  assert.equal(r.seqOk, false);
  assert.equal(r.firstBadSeq, 13);
});

test("tail truncation keeps hashes, signatures and seq intact: only the anchor sees it", async () => {
  const recs = eventsOf("clean_catch");
  const cut = Chain.simulateTamper(recs, { mode: "truncate", count: 8 });
  assert.equal(cut.length, recs.length - 8);
  const r = await verify(cut);
  assert.deepEqual(r, { valid: true, verifiedCount: cut.length, brokenAtEventId: null, seqOk: true,
    signaturesValid: true, firstBadSeq: null, firstBadSignatureEventId: null });
  const a = await Chain.verifyCheckpoint(cut, loadEmbeddedCheckpoint("clean_catch"), signer);
  assert.equal(a.anchored, false);
  assert.deepEqual(a.reasons, ["tail_truncated", "seq_gap", "merkle_mismatch"]);
  assert.equal(a.reason, "tail_truncated");
  assert.equal(a.expectedLastSeq, recs.length);
  assert.equal(a.actualLastSeq, cut.length);
});

for (const name of SCENARIOS) {
  test(`verifyCheckpoint matches the Python anchor verdict for ${name}`, async () => {
    const a = await Chain.verifyCheckpoint(eventsOf(name), loadEmbeddedCheckpoint(name), signer);
    const py = anchorOf(name);
    assert.deepEqual(
      { anchored: a.anchored, reason: a.reason, reasons: a.reasons, expectedLastSeq: a.expectedLastSeq,
        actualLastSeq: a.actualLastSeq, missingHeartbeatSeqs: a.missingHeartbeatSeqs,
        recordsAfterCheckpoint: a.recordsAfterCheckpoint },
      { anchored: py.anchored, reason: py.reason, reasons: py.reasons, expectedLastSeq: py.expected_last_seq,
        actualLastSeq: py.actual_last_seq, missingHeartbeatSeqs: py.missing_heartbeat_seqs,
        recordsAfterCheckpoint: py.records_after_checkpoint });
  });
}

test("log_truncation: chain valid, seq ok, anchor broken, heartbeat 60 missing", async () => {
  const recs = eventsOf("log_truncation");
  const r = await verify(recs);
  assert.equal(r.valid, true);
  assert.equal(r.seqOk, true);
  const a = await Chain.verifyCheckpoint(recs, loadEmbeddedCheckpoint("log_truncation"), signer);
  assert.equal(a.anchored, false);
  assert.deepEqual(a.missingHeartbeatSeqs, [60]);
});

test("audit_tamper is anchored: the checkpoint was cut from the intact log, edits do not move the tail", async () => {
  const a = await Chain.verifyCheckpoint(eventsOf("audit_tamper"), loadEmbeddedCheckpoint("audit_tamper"), signer);
  assert.equal(a.anchored, true);
});

test("checkpoint failures: missing, malformed, forged signature, wrong key_id, forged root", async () => {
  const recs = eventsOf("clean_catch");
  const cp = loadEmbeddedCheckpoint("clean_catch");
  assert.equal((await Chain.verifyCheckpoint(recs, null, signer)).reason, "missing_checkpoint");
  for (const bad of [[], "x", 7, {}, { ...cp, last_seq: 1.5 }, { ...cp, n_records: 0 }, { ...cp, extra: "x" },
    { ...cp, merkle_root: "ab" }, { ...cp, signature: "00" }]) {
    assert.equal((await Chain.verifyCheckpoint(recs, bad, signer)).reason, "malformed_checkpoint");
  }
  const zero = await Chain.verifyCheckpoint(recs, { ...cp, signature: "0".repeat(128) }, signer);
  assert.equal(zero.reason, "bad_signature");
  assert.equal((await Chain.verifyCheckpoint(recs, { ...cp, key_id: "other" }, signer)).reason, "bad_signature");
  const root = await Chain.verifyCheckpoint(recs, { ...cp, merkle_root: "f".repeat(64) }, signer);
  assert.deepEqual(root.reasons, ["bad_signature", "merkle_mismatch"]);
  assert.equal((await Chain.verifyCheckpoint(recs, cp, null)).reason, "bad_signature");
});

test("a log that grew after the checkpoint is still anchored", async () => {
  const cp = loadEmbeddedCheckpoint("clean_catch");
  const recs = eventsOf("clean_catch");
  const a = await Chain.verifyCheckpoint(recs.slice(0, cp.n_records), cp, signer);
  assert.equal(a.anchored, true);
  assert.equal(a.recordsAfterCheckpoint, 0);
});

test("merkleRoot: empty is sha256 of nothing, one leaf is the leaf, odd node is promoted", async () => {
  assert.equal(await Chain.merkleRoot([]), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  const a = "11".repeat(32), b = "22".repeat(32), c = "33".repeat(32);
  assert.equal(await Chain.merkleRoot([a]), a);
  assert.equal(await Chain.merkleRoot([a, b, c]), await Chain.merkleRoot([await Chain.merkleRoot([a, b]), c]));
});

test("simulateTamper truncate: returns copies, validates count, and field mode still works via options", () => {
  const orig = eventsOf("clean_catch");
  const snap = JSON.stringify(orig);
  const cut = Chain.simulateTamper(orig, { mode: "truncate", count: 3 });
  assert.equal(JSON.stringify(orig), snap);
  assert.deepEqual(cut, orig.slice(0, -3));
  assert.notEqual(cut[0], orig[0]);
  for (const count of [0, -1, 1.5, orig.length, orig.length + 1]) {
    assert.throws(() => Chain.simulateTamper(orig, { mode: "truncate", count }));
  }
  assert.throws(() => Chain.simulateTamper(orig, { mode: "nope" }));
  const viaOpts = Chain.simulateTamper(orig, { mode: "field", eventId: orig[2].event_id, field: "actor_id", value: "u-x" });
  assert.equal(viaOpts[2].actor_id, "u-x");
  assert.throws(() => Chain.simulateTamper(orig, { mode: "field", eventId: orig[2].event_id, field: "signature", value: "x" }));
  // seq is hashed, so editing it is a legal tamper that the chain must catch.
  assert.equal(Chain.simulateTamper(orig, { mode: "field", eventId: orig[2].event_id, field: "seq", value: 99 })[2].seq, 99);
});
