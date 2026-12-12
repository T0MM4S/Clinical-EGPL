# Phase 4: Adversarial Resilience

Intended filename: `docs/Phase-4-Adversarial-Resilience.md` once committed.
Builds on Phase 3 (`phase-3-complete`). Closes the two residual risks Phase 2 documented honestly
in `docs/THREAT_MODEL.md` (T7 tail deletion, T8 full-chain recomputation) and extends detection
from the access plane to the sensor plane. Still synthetic/public data only; no real clinical
systems are assessed anywhere.

## Goal

Move the audit log from "tamper-evident" to "tamper-resistant under a stated key-custody
assumption," make log truncation detectable, and detect sensor-plane attacks (frozen/replayed
camera feed, visibility collapse) inside the same hash-chained, Sigma-detected pipeline — so the
web demo can show a *countermeasure*, not just a weakness.

## Global Constraints

- All new cryptographic verification must be reproducible: committed checkpoints stay
  byte-for-byte deterministic across builds and platforms (same rule as Phase 1–3).
- The JS/browser side verifies signatures with **WebCrypto only** — no crypto libraries, no
  `fetch`, no external requests. Algorithm choice is constrained by this (see Task 1).
- Python/JS canonicalization parity is preserved: `web/chain.js` and `src/audit.py` must agree
  on every record field. Any new field type that can diverge (floats, booleans) is forbidden;
  integers that round-trip identically are allowed **only** with a parity test added first.
- Honest limits stay honest: simulated key custody is documented as simulated. No claim of
  HIPAA compliance, no claim of production key management.
- Nothing is pushed to GitHub; work happens on a `phase-4` branch; author/committer
  `T0MM4S <T0MM4S@users.noreply.github.com>`; zero AI attribution trailers in any commit.

## Design Decisions (made here so reviewers can attack them, not discover them)

1. **Algorithm: ECDSA P-256 + SHA-256, not Ed25519.** Ed25519 is cleaner but WebCrypto support
   is too recent to rely on across browsers. ECDSA P-256 verify is universal in WebCrypto,
   Node, and Python `cryptography`. Signing happens only in Python; the browser only verifies.
2. **Signature encoding: raw 64-byte IEEE P1363 (`r || s`), hex-encoded on the record.**
   Python `cryptography` emits ASN.1 DER by default; WebCrypto `crypto.subtle.verify` expects
   the raw 64-byte form. `src/signing.py` must convert with
   `decode_dss_signature`/`encode_dss_signature` so Python and the browser verify identical
   bytes. A test must feed a known signature through both encodings.
   **Signed payload bytes are pinned:** both sides sign/verify the 64-character UTF-8/ASCII
   hex *string* of `record_hash` — Python `record_hash.encode("utf-8")`, browser
   `new TextEncoder().encode(recordHash)` — NOT the raw 32-byte decoded digest.
3. **Deterministic signing: prefer native, fall back to RFC 6979.** First check whether the
   pinned `cryptography` version supports `ec.ECDSA(hashes.SHA256(),
   deterministic_signing=True)` — if yes, use it. If not, implement RFC 6979 in
   `src/signing.py` and verify it against the official **RFC 6979 Appendix A.2.5 (P-256) test
   vectors** in `tests/test_signing.py`. Determinism is required: randomized ECDSA would break
   byte-reproducible checkpoints. Verification is unaffected either way.
   **Dependency:** `cryptography` must be a direct pinned entry in `requirements.txt` (it may
   currently be transitive via MediaPipe). Pin a version published ≥7 days ago; if the pinned
   version lacks `deterministic_signing`, say so in `docs/PHASE4.md` and use the RFC 6979 path.
4. **`key_id` is a first-class record field.** Every signed record carries `key_id`
   (e.g., `"dev-ec-p256-01"`) and it IS included in `_canonical_json` — only `prev_hash`,
   `record_hash`, and `signature` are excluded. This binds each signature to a key identity so
   a future key rotation doesn't silently invalidate history.
5. **Dev keypair committed under `keys/dev/`, labeled INSECURE.** Filenames are exactly
   `keys/dev/INSECURE-ec-p256-private.pem` and `keys/dev/INSECURE-ec-p256-public.pem` — the
   INSECURE marker is in the filename itself, referenced identically in code, tests, build
   script, README, and THREAT_MODEL. Reproducible builds require a stable key. The private key
   being public means signatures prove integrity only against parties *without* key access —
   `THREAT_MODEL.md` must state this plainly (T11: key compromise voids non-repudiation).
   Production framing: the `Signer` interface is the abstraction a TPM/HSM/KMS would implement.
6. **`signature` is excluded from the hash payload.** The hash chain stays
   `SHA256(prev_hash + canonical_json)`; `signature` signs the resulting `record_hash`.
   `seq` and `key_id` ARE covered by the hash (part of record integrity).
7. **`seq` is a JSON integer.** Python `json.dumps(1)` → `1`, JS `String(1)` → `1` — identical.
   Floats/booleans remain forbidden. `web/chain.js` canonicalize is extended to accept safe
   integers and the parity suite gains integer cases *before* `src/audit.py` emits them.
8. **Heartbeats are audit events, not a side channel.** The generator emits
   `action="heartbeat"` by `actor_id="sys-auditd-01"`, `role="secops_admin"`, every 10
   records. They flow through the same hash chain — heartbeats can't be skipped without
   breaking `seq`.
9. **Sensor anomalies become audit events.** Freeze/visibility detection runs at extract
   time; anomalies are appended to the access log as `action="camera_freeze"` /
   `action="visibility_collapse"` events by `actor_id="sys-edge-01"`. This puts sensor-plane
   evidence inside the same tamper-evident chain and lets ordinary Sigma rules catch it — no
   parallel detection path.
10. **New scenarios:** `log_truncation` (tail deletion — Phase 2's known-invisible attack, now
    caught) and `camera_freeze` (static feed → freeze events → rule fires). Six scenarios
    total. **Scenario semantics must be preserved:** `audit_tamper` keeps modifying
    `actor_id` at record 30 *after* hashing/signing (broken hash + broken signature);
    `log_truncation` writes `chain_checkpoint.json` from the intact log *then* truncates
    trailing records (valid local chain + broken external anchor).
11. **Out of scope:** ABAC/Rego, crypto-shredding/DEK-KDE, SBOM/provenance attestation, real
    backend/endpoints/database. Those belong to a productization phase where real data exists.

## Review Focus

- Signature verification must fail closed: missing/invalid signature, wrong `key_id`, or
  non-canonical encoding must mark the chain invalid, never skip. (Task 1)
- `verify_audit_chain` output shape changes; every caller (`src/detect.py`, `src/report.py`,
  `src/investigate.py`, tests) must be migrated in the same commit — no stale callers. (Task 1)
- The truncation scenario must prove the *new* controls fire: seq gap AND missing heartbeat
  AND checkpoint mismatch — assert all three, not just "invalid". (Task 3)
- JS parity: `chain.js` verify must reproduce Python's verdict on signed records including
  signature failures, using the same raw `r||s` encoding. Parity suite extended BEFORE Python
  emits new fields. (Task 4)
- Committed `keys/dev/` private key must be unmistakably labeled INSECURE in filename,
  README, and THREAT_MODEL — a reviewer skimming must not mistake it for production custody.
- `scripts/parity_cli.mjs` is the parity CLI's current home (moved there in the Phase 3 fix
  commit). Do NOT move it back into `tests/web/` — `node --test tests/web/*.mjs` would pick
  it up as a failing test.

---

## Task 1: Signing, Sequence Numbers, and Heartbeats (`src/signing.py`, `src/audit.py`)

Files:
- Create: `src/signing.py`, `keys/dev/` (`INSECURE-ec-p256-private.pem`,
  `INSECURE-ec-p256-public.pem`, `INSECURE-DEV-KEYS.md`), `tests/test_signing.py`
- Modify: `src/audit.py`, `src/report.py` (generator call sites), `tests/test_audit.py`

Interfaces:
- `Signer` protocol: `key_id -> str`, `public_key_pem -> str`, `sign(message: bytes) -> bytes`
  (returns raw 64-byte `r||s`), `verify(message: bytes, signature: bytes) -> bool`.
  One implementation: `DevSigner` loading `keys/dev/INSECURE-ec-p256-private.pem` /
  `INSECURE-ec-p256-public.pem`.
- `_canonical_json` excludes `prev_hash`, `record_hash`, `signature`; includes `seq`,
  `key_id`, and all existing fields.
- `_build_record` gains `seq` (int, 1-based per file), `key_id`, and `signature` fields;
  `signature` = hex of `sign(record_hash.encode())` computed AFTER `record_hash`, stored as
  raw `r||s` hex (128 chars).
- `verify_audit_chain` returns additionally: `seq_ok: bool`, `signatures_valid: bool`,
  `first_bad_seq: int | None`, `first_bad_signature_event_id: str | None`. Existing keys
  (`valid`, `verified_count`, `broken_at_event_id`) keep their meaning.
- **Seq-gap semantics are pinned:** `seq_ok` detects *interior* gaps only. Deleting the TAIL
  leaves surviving `seq` values contiguous (`1..52` of `1..60`), so `verify_audit_chain` alone
  still reports `seq_ok == True` — tail truncation is exclusively the anchor's job (Task 2).
  Tests must assert both cases separately: an interior-record deletion → `seq_ok == False`;
  a tail truncation → `seq_ok == True` AND `verify_chain_checkpoint` reports the mismatch.
- Generator emits heartbeat events every 10 records (action `heartbeat`, actor
  `sys-auditd-01`, role `secops_admin`, resource `audit-chain`).

TDD steps: failing tests for (a) signature verifies on clean log, (b) tampered record →
`signatures_valid == False` AND names the event, (c) recomputed-chain attack (attacker rewrites
all hashes AND seqs correctly but can't sign) → `signatures_valid == False` while
`verified_count` may be full — this is THE Phase 4 proof, (d) seq gap detection, (e) heartbeat
cadence, (f) RFC 6979 vectors or native-determinism spot-check, (g) DER-vs-P1363 encoding
equivalence. Run `python scenarios/build_scenarios.py && python -m src.report`, migrate all
callers, commit `feat: signed audit records with sequence numbers and heartbeats`.

## Task 2: External Chain Anchor / Checkpoint (`src/anchor.py`)

Files:
- Create: `src/anchor.py`, `tests/test_anchor.py`
- Modify: `src/report.py` (write checkpoint), `src/audit.py` (verify accepts optional anchor),
  `src/investigate.py` (surface anchor status in incidents)

Interfaces:
- `write_chain_checkpoint(log_path, out_dir) -> dict`: computes Merkle root over
  `record_hash`es (pairwise SHA-256, odd node promoted), signs the root with the dev signer,
  writes `checkpoints/<scenario>/chain_checkpoint.json`:
  `{last_seq, last_record_hash, merkle_root, signature, key_id, timestamp, n_records}`.
- `verify_chain_checkpoint(log_path, checkpoint_path) -> dict`: re-derives Merkle root from the
  log, verifies signature, compares `last_seq`/`last_record_hash`/`n_records`. Returns
  `{anchored: bool, reason: str | None}` — `reason` distinguishes `tail_truncated`,
  `seq_gap`, `merkle_mismatch`, `bad_signature`, `missing_checkpoint`.
- Tail deletion is now caught: deleting trailing records leaves `verify_audit_chain` valid
  (documented limit) but `verify_chain_checkpoint` returns `tail_truncated`/`seq_gap`.
- `build_incident` includes `anchor_status` in the incident when present.

TDD: failing tests for checkpoint round-trip, each failure reason, and the tail-truncation
proof. Commit `feat: signed external checkpoint anchoring the audit chain tail`.

## Task 3: Sensor-Plane Detection + Two New Scenarios

Files:
- Modify: `src/extract.py` (per-frame torso-angle delta + visibility window metrics →
  `sensor_flags` in `01_extract`), `src/audit.py` generator (emit `camera_freeze` /
  `visibility_collapse` events), `src/report.py` SCENARIOS tuple → six,
  `detection-rules/` (+2 Sigma rules), `docs/rule_catalog.yml`, `docs/THREAT_MODEL.md`
- Create: `scenarios/log_truncation/`, `scenarios/camera_freeze/` (via `build_scenarios.py`
  modes), `tests/test_sensor_rules.py`

Interfaces:
- `camera_freeze`: ≥15 consecutive frames with identical hip AND shoulder coordinates (the
  synthetic fixture supports this — loop a static segment) → one `camera_freeze` event per
  episode, resource = frame range.
- `visibility_collapse`: windowed mean visibility drops below 0.3 for ≥10 consecutive frames
  while pose is otherwise tracked → `visibility_collapse` event.
- Sigma rules `camera_freeze_replay.yml` (≥3 freeze events / 10 min → high) and
  `sensor_blinding.yml` (≥2 collapse events / 10 min → medium), catalog entries with MITRE
  ATLAS mappings (`AML.T0015` evasion — use the catalog's existing schema; if it only supports
  ATT&CK, add an `atlas_id` field).
- `log_truncation` scenario: generate a normal log, write `chain_checkpoint.json` from the
  INTACT log, THEN delete the last 8 records — so the demo shows anchor catching what the
  chain can't. Expected verdict: `verify_audit_chain` → `valid: true, seq_ok: true` (surviving
  seqs are contiguous); `verify_chain_checkpoint` → `tail_truncated`/`seq_gap`/`merkle_mismatch`.
  Builder comments must explain this construction honestly.
- `audit_tamper` semantics unchanged: `actor_id` forged at record 30 AFTER hashing+signing →
  broken hash AND broken signature.
- `THREAT_MODEL.md`: T7/T8 → mitigated-with-caveats; new T11 (dev-key custody), T12 (sensor
  spoofing coverage and its limits).

TDD per rule + scenario drift tests. Regenerate `scenarios/` + `checkpoints/`.
Commit `feat: sensor-plane detections, truncation scenario, catalog and threat model updates`.

## Task 4: Browser Parity + Demo Update (`web/chain.js`, `web/app.js`, build script)

Files:
- Modify: `web/chain.js`, `web/app.js`, `scripts/build_web_demo.py`,
  `tests/web/*.mjs`, `scripts/parity_cli.mjs`, `tests/test_web_chain_parity.py`,
  `docs/PHASE4.md`
- Do NOT touch `tests/web/` file layout — `parity_cli.mjs` stays in `scripts/`.

Interfaces:
- `canonicalize` accepts safe integers (|n| ≤ 2^53, `Number.isInteger`) — extend FIRST, add
  parity cases (int fields, `key_id`, signature exclusion) to
  `tests/test_web_chain_parity.py` via `scripts/parity_cli.mjs`, THEN confirm `src/audit.py`
  emitters match (ordering matters — parity before emit).
- `verifyChain` returns additionally `seqOk`, `signaturesValid`, `firstBadSeq`,
  `firstBadSignatureEventId`; verifies ECDSA P-256 over the raw 64-byte `r||s` signature
  (hex-decoded) via `crypto.subtle.verify` — import the dev public key embedded in the bundle
  (build script embeds the SPKI DER as base64 or JWK — pick one, document it).
- `verifyCheckpoint(records, checkpoint)` in chain.js mirrors `verify_chain_checkpoint`.
- `simulateTamper` gains a `mode`: `"field"` (existing) and `"truncate"` (drop last N records)
  — the demo's tamper control offers both; truncate shows chain-still-valid + anchor-broken,
  which is the money shot for T7.
- `app.js`: chain chip shows anchor status; new scenarios appear as tabs automatically via
  `scenario_order`; `log_truncation` opens with the anchor already broken; the record detail
  panel renders the new `seq`, `key_id`, and `signature` fields (it currently hardcodes the
  Phase 2 field list — update it).
- `build_web_demo.py` embeds `chain_checkpoint.json` per scenario and the dev public key.

TDD: extend parity cases first, then JS verify tests, then UI wiring. Regenerate
`web/index.html`; CI `git diff --exit-code` must stay green.
Commit `feat: browser-side signature and anchor verification for the demo`.

## Task 5: Docs, Threat Model, CI, Handoff

- `docs/THREAT_MODEL.md` final pass (T7/T8/T11/T12 wording), `docs/PHASE4.md` decision ledger
  (every spec-gap ruling + cost-if-wrong, matching PHASE2/PHASE3 style), README update
  (six scenarios, signing caveat one-liner), `keys/dev/INSECURE-DEV-KEYS.md`.
- Confirm INSECURE labeling everywhere the key is mentioned: filenames, README, THREAT_MODEL.
- CI: no new jobs needed — `web` job already rebuilds + diffs; confirm `pytest` count grew and
  parity tests run (node is in both jobs now).
- Full verification: `pytest`, `node --test tests/web/test_*.mjs`,
  `scripts/check_external_refs.mjs`, `git diff --exit-code web/index.html`,
  `scripts/scan_forbidden.sh` with the full name list, manual six-scenario walkthrough incl.
  truncate-mode tamper on `clean_catch`.
- Commit `docs: Phase 4 notes, threat model updates and insecure-dev-key labeling`, move
  `phase-4-complete` tag, print full `git log phase-3..phase-4`, export verified bundle.
  NO PUSH.

## Self-Review

- Spec coverage: T7/T8 closure (Tasks 1–2), sensor plane (Task 3), demo parity (Task 4),
  docs/CI (Task 5). Deferred items (ABAC, crypto-shredding, SBOM, backend) explicitly out of
  scope — they need real data to matter.
- Encoding is now specified twice (P1363 raw `r||s`) because it's the classic Python↔WebCrypto
  mismatch — both sides must agree on bytes, not just algorithms.
- Parity ordering is called out twice because it's the easiest thing to get wrong: JS must
  accept integers BEFORE Python emits them, and parity cases must exist BEFORE the emitters
  change.
- The `log_truncation` scenario's construction (checkpoint-then-truncate) is unusual and is
  flagged for honest documentation — a reviewer should check the scenario builder comments
  explain it, not just the docs.
- `audit_tamper` vs `log_truncation` semantics are now explicitly differentiated: one breaks
  signatures, the other breaks only the external anchor. Both must remain demonstrable.
- Key custody is the load-bearing honesty point: dev private key is committed BY DESIGN for
  reproducibility; every doc must say production custody is external (TPM/HSM/KMS) and the
  signature scheme is custody-agnostic.

## Execution Handoff

Recommended: superpowers:subagent-driven-development. Task 1 alone first (everything depends
on the record schema). Tasks 2 and 3 can run in parallel after Task 1 (disjoint files except
`src/report.py` — sequence Task 3's report.py changes after Task 2 lands, or assign report.py
to one owner). Task 4 alone (touches many files). Task 5 last.
