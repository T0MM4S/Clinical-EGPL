/* Hash-chain, signature and checkpoint verification in the browser. Mirrors src/audit.py (_canonical_json,
   _record_hash, verify_audit_chain) and src/anchor.py (merkle_root, verify_chain_checkpoint). Signatures are
   ECDSA P-256 over the UTF-8 bytes of the record_hash hex string, in the raw 64-byte r||s form WebCrypto uses. Classic script (UMD): a browser loads it with a script tag, Node imports it.
   Records hold strings, nulls and safe integers (such as `seq`); anything else, floats and booleans
   included, throws so a parity break is never silent. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.Chain = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var GENESIS = "0".repeat(64);
  var HASH_FIELDS = ["prev_hash", "record_hash"];
  var NOT_HASHED = ["prev_hash", "record_hash", "signature"]; // the fields canonicalize leaves out
  var SHORT = { 8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r", 34: '\\"', 92: "\\\\" };

  // Same escaping as Python json.dumps(ensure_ascii=False): quote, backslash and C0 controls only.
  function quote(s) {
    var out = '"';
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (SHORT[c] !== undefined) out += SHORT[c];
      else if (c < 0x20) out += "\\u" + ("0000" + c.toString(16)).slice(-4);
      else out += s.charAt(i);
    }
    return out + '"';
  }

  // Order by Unicode code point (Python's str ordering), not by UTF-16 unit.
  function cmp(a, b) {
    var x = Array.from(a), y = Array.from(b);
    for (var i = 0; i < Math.min(x.length, y.length); i++) {
      var d = x[i].codePointAt(0) - y[i].codePointAt(0);
      if (d !== 0) return d;
    }
    return x.length - y.length;
  }

  function isObject(v) {
    return v !== null && typeof v === "object" && !Array.isArray(v);
  }

  function canonicalize(record) {
    if (!isObject(record)) throw new TypeError("record must be an object");
    var keys = Object.keys(record).filter(function (k) { return NOT_HASHED.indexOf(k) < 0; }).sort(cmp);
    var parts = keys.map(function (k) {
      var v = record[k];
      if (v === null) return quote(k) + ":null";
      if (typeof v === "string") return quote(k) + ":" + quote(v);
      if (typeof v === "number" && Number.isSafeInteger(v)) return quote(k) + ":" + String(v);
      throw new TypeError("field " + k + " must be a string, null or a safe integer");
    });
    return "{" + parts.join(",") + "}";
  }

  function hex(buf) {
    return Array.from(new Uint8Array(buf)).map(function (b) { return ("0" + b.toString(16)).slice(-2); }).join("");
  }

  async function recordHash(record, prevHash) {
    var prev = prevHash === undefined ? record.prev_hash : prevHash;
    var bytes = new TextEncoder().encode(prev + canonicalize(record));
    return hex(await globalThis.crypto.subtle.digest("SHA-256", bytes));
  }

  var HASH64 = /^[0-9a-f]{64}$/;
  var SIG128 = /^[0-9a-f]{128}$/;
  var HEARTBEAT_EVERY = 10;
  var CHECKPOINT_FIELDS = ["last_seq", "last_record_hash", "merkle_root", "signature", "key_id", "timestamp", "n_records"];

  function isInt(v) { return typeof v === "number" && Number.isSafeInteger(v); }

  function hexToBytes(h) {
    var out = new Uint8Array(h.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }

  // The signer is { keyId, publicKey } where publicKey is an ECDSA P-256 verify-only CryptoKey.
  // importSigner builds it from the bundle's `signing` block (key_id + SPKI DER as base64).
  async function importSigner(signing) {
    var bin = atob(signing.public_key_spki_base64);
    var der = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) der[i] = bin.charCodeAt(i);
    var key = await globalThis.crypto.subtle.importKey("spki", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return { keyId: signing.key_id, publicKey: key };
  }

  // Raw 64-byte r||s over the UTF-8 bytes of the hex string `message`. False on anything wrong, never throws.
  async function verifySignature(signer, message, sigHex) {
    if (!signer || !signer.publicKey || typeof sigHex !== "string" || !SIG128.test(sigHex)) return false;
    try {
      return await globalThis.crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, signer.publicKey,
        hexToBytes(sigHex), new TextEncoder().encode(message)) === true;
    } catch (e) {
      return false;
    }
  }

  // Mirrors src/audit.py::verify_audit_chain: hash chain, signatures over the RECOMPUTED hash, seq.
  // Fail closed: a missing signer, key_id, signature or seq makes the log invalid, never skips the check.
  async function verifyChain(records, signer) {
    var expectedPrev = GENESIS, expectedSeq = 1;
    var verified = 0, hashIntact = true, brokenAt = null;
    var seqOk = true, firstBadSeq = null, sigsOk = true, firstBadSig = null;
    for (var i = 0; i < records.length; i++) {
      var rec = records[i];
      if (!isObject(rec)) {
        return { valid: false, verifiedCount: verified, brokenAtEventId: null, seqOk: false,
                 signaturesValid: false, firstBadSeq: expectedSeq, firstBadSignatureEventId: null };
      }
      var id = rec.event_id === undefined ? null : rec.event_id;
      var storedPrev = rec.prev_hash, storedHash = rec.record_hash, fresh = null;
      var hashOk = typeof storedPrev === "string" && typeof storedHash === "string";
      if (hashOk) {
        try { fresh = await recordHash(rec, storedPrev); } catch (e) { fresh = null; hashOk = false; }
      }
      if (hashOk) hashOk = storedPrev === expectedPrev && storedHash === fresh;
      if (hashOk && hashIntact) { verified++; expectedPrev = storedHash; }
      else if (hashIntact) { hashIntact = false; brokenAt = id; }
      if (seqOk && !(isInt(rec.seq) && rec.seq === expectedSeq)) { seqOk = false; firstBadSeq = expectedSeq; }
      expectedSeq++;
      if (sigsOk) {
        var good = fresh !== null && !!signer && rec.key_id === signer.keyId && typeof rec.signature === "string"
          && await verifySignature(signer, fresh, rec.signature);
        if (!good) { sigsOk = false; firstBadSig = id; }
      }
    }
    return { valid: hashIntact && seqOk && sigsOk, verifiedCount: verified, brokenAtEventId: brokenAt,
             seqOk: seqOk, signaturesValid: sigsOk, firstBadSeq: firstBadSeq, firstBadSignatureEventId: firstBadSig };
  }

  async function sha256(bytes) { return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes)); }

  // Pairwise SHA-256 over the 32-byte digests, an odd node promoted unchanged (src/anchor.py::merkle_root).
  async function merkleRoot(hashes) {
    if (!hashes.length) return hex(await sha256(new Uint8Array(0)));
    var level = hashes.map(hexToBytes);
    while (level.length > 1) {
      var next = [];
      for (var i = 0; i + 1 < level.length; i += 2) {
        var joined = new Uint8Array(64);
        joined.set(level[i], 0); joined.set(level[i + 1], 32);
        next.push(await sha256(joined));
      }
      if (level.length % 2) next.push(level[level.length - 1]);
      level = next;
    }
    return hex(level[0]);
  }

  var REASON_ORDER = ["missing_checkpoint", "malformed_checkpoint", "bad_signature", "tail_truncated", "seq_gap", "merkle_mismatch"];

  function anchorResult(reasons, expectedLastSeq, actualLastSeq, missing, after) {
    var uniq = REASON_ORDER.filter(function (r) { return reasons.indexOf(r) >= 0; });
    return { anchored: uniq.length === 0, reason: uniq.length ? uniq[0] : null, reasons: uniq,
             expectedLastSeq: expectedLastSeq, actualLastSeq: actualLastSeq,
             missingHeartbeatSeqs: missing, recordsAfterCheckpoint: after };
  }

  function wellFormed(cp) {
    if (!isObject(cp)) return false;
    var keys = Object.keys(cp);
    if (keys.length !== CHECKPOINT_FIELDS.length || !CHECKPOINT_FIELDS.every(function (k) { return keys.indexOf(k) >= 0; })) return false;
    return isInt(cp.last_seq) && isInt(cp.n_records) && cp.n_records >= 1 && cp.last_seq >= 1
      && typeof cp.last_record_hash === "string" && HASH64.test(cp.last_record_hash)
      && typeof cp.merkle_root === "string" && HASH64.test(cp.merkle_root)
      && typeof cp.signature === "string" && SIG128.test(cp.signature)
      && typeof cp.key_id === "string" && typeof cp.timestamp === "string";
  }

  // Mirrors src/anchor.py::verify_chain_checkpoint. `checkpoint` null/undefined means no checkpoint file.
  async function verifyCheckpoint(records, checkpoint, signer) {
    var n = records.length;
    var last = n ? records[n - 1] : null;
    var actualLast = last && isObject(last) && isInt(last.seq) ? last.seq : null;
    if (checkpoint === null || checkpoint === undefined) return anchorResult(["missing_checkpoint"], null, actualLast, [], 0);
    if (!wellFormed(checkpoint)) return anchorResult(["malformed_checkpoint"], null, actualLast, [], 0);

    var reasons = [];
    if (!signer || checkpoint.key_id !== signer.keyId || !(await verifySignature(signer, checkpoint.merkle_root, checkpoint.signature))) {
      reasons.push("bad_signature");
    }
    var k = checkpoint.n_records;
    var hashes = records.map(function (r) { return isObject(r) && typeof r.record_hash === "string" && HASH64.test(r.record_hash) ? r.record_hash : null; });
    var seqs = records.map(function (r) { return isObject(r) && isInt(r.seq) ? r.seq : null; });
    var present = Math.min(n, k);
    if (n < k) reasons.push("tail_truncated");
    var contiguous = true;
    for (var i = 0; i < present; i++) if (seqs[i] !== i + 1) { contiguous = false; break; }
    if (n < k || !contiguous) reasons.push("seq_gap");
    var prefix = hashes.slice(0, k);
    var mismatch = n < k || prefix.indexOf(null) >= 0;
    if (!mismatch) mismatch = (await merkleRoot(prefix)) !== checkpoint.merkle_root
      || prefix[k - 1] !== checkpoint.last_record_hash || seqs[k - 1] !== checkpoint.last_seq;
    if (mismatch) reasons.push("merkle_mismatch");

    var beats = {};
    records.forEach(function (r, idx) { if (isObject(r) && r.action === "heartbeat" && seqs[idx] !== null) beats[seqs[idx]] = true; });
    var missing = [];
    for (var s = HEARTBEAT_EVERY; s <= checkpoint.last_seq; s += HEARTBEAT_EVERY) if (!beats[s]) missing.push(s);
    return anchorResult(reasons, checkpoint.last_seq, actualLast, missing, Math.max(0, n - k));
  }

  function copyAll(records) { return records.map(function (r) { return Object.assign({}, r); }); }

  // Two ways to damage a log, both on a COPY (the caller's array and objects are never touched):
  //   field:    simulateTamper(records, eventId, field, value)  or  simulateTamper(records, {mode:"field", eventId, field, value})
  //             an edit after the fact; the target keeps its old hashes and signature.
  //   truncate: simulateTamper(records, {mode:"truncate", count})  drops the last `count` records. The survivors
  //             still chain, still verify and still count 1, 2, 3, so only the signed checkpoint notices.
  function simulateTamper(records, a, field, newValue) {
    var opts = isObject(a) ? a : { mode: "field", eventId: a, field: field, value: newValue };
    if (opts.mode === "truncate") {
      var count = opts.count === undefined ? 8 : opts.count;
      if (!Number.isInteger(count) || count < 1 || count >= records.length) throw new Error("count must be between 1 and " + (records.length - 1));
      return copyAll(records.slice(0, records.length - count));
    }
    if (opts.mode !== "field") throw new Error("unknown tamper mode " + opts.mode);
    if (NOT_HASHED.indexOf(opts.field) >= 0) throw new Error("refusing to edit " + opts.field);
    var copy = copyAll(records);
    var target = copy.find(function (r) { return r.event_id === opts.eventId; });
    if (!target) throw new Error("unknown event_id " + opts.eventId);
    if (!Object.prototype.hasOwnProperty.call(target, opts.field)) throw new Error("unknown field " + opts.field);
    target[opts.field] = opts.value;
    return copy;
  }

  function cryptoAvailable(env) {
    env = env === undefined ? globalThis : env;
    var ok = env.isSecureContext !== false && !!(env.crypto && env.crypto.subtle);
    if (ok) return { ok: true, hint: "" };
    return {
      ok: false,
      hint: "Hash verification needs a secure context (crypto.subtle is unavailable here). Serve the page over " +
        "localhost with `python -m http.server 8000 -d web` and open localhost:8000, or use the GitHub Pages copy."
    };
  }

  return { GENESIS: GENESIS, HEARTBEAT_EVERY: HEARTBEAT_EVERY, canonicalize: canonicalize, recordHash: recordHash,
           importSigner: importSigner, verifySignature: verifySignature, verifyChain: verifyChain,
           merkleRoot: merkleRoot, verifyCheckpoint: verifyCheckpoint,
           simulateTamper: simulateTamper, cryptoAvailable: cryptoAvailable };
});
