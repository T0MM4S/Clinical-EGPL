/* Hash-chain verification in the browser. Mirrors src/audit.py (_canonical_json, _record_hash,
   verify_audit_chain). Classic script (UMD): a browser loads it with a script tag, Node imports it.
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

  async function verifyChain(records) {
    var expectedPrev = GENESIS;
    var verified = 0;
    for (var i = 0; i < records.length; i++) {
      var rec = records[i];
      if (!isObject(rec)) return { valid: false, verifiedCount: verified, brokenAtEventId: null };
      var storedPrev = rec.prev_hash, storedHash = rec.record_hash;
      var ok = typeof storedPrev === "string" && typeof storedHash === "string" && storedPrev === expectedPrev;
      if (ok) ok = storedHash === (await recordHash(rec, storedPrev));
      if (!ok) {
        return { valid: false, verifiedCount: verified, brokenAtEventId: rec.event_id === undefined ? null : rec.event_id };
      }
      expectedPrev = storedHash;
      verified++;
    }
    return { valid: true, verifiedCount: verified, brokenAtEventId: null };
  }

  // An edit after the fact: new array of new objects, the target keeps its old hashes.
  function simulateTamper(records, eventId, field, newValue) {
    if (NOT_HASHED.indexOf(field) >= 0) throw new Error("refusing to edit " + field);
    var copy = records.map(function (r) { return Object.assign({}, r); });
    var target = copy.find(function (r) { return r.event_id === eventId; });
    if (!target) throw new Error("unknown event_id " + eventId);
    if (!Object.prototype.hasOwnProperty.call(target, field)) throw new Error("unknown field " + field);
    target[field] = newValue;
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

  return { GENESIS: GENESIS, canonicalize: canonicalize, recordHash: recordHash, verifyChain: verifyChain,
           simulateTamper: simulateTamper, cryptoAvailable: cryptoAvailable };
});
