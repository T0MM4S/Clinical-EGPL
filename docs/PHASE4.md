# Phase 4 notes: adversarial resilience

Phase 4 (`docs/Phase-4-Adversarial-Resilience.md`) closes the gaps the Phase 2 threat model admitted: a log whose chain
is recomputed after an edit, a log whose tail is deleted, and a camera that lies. It adds signed audit records with
sequence numbers and heartbeats, a signed external checkpoint, two sensor-plane detections, two new scenarios (six in
all), and the same verification in the browser.

## What shipped

- `src/signing.py`: ECDSA P-256 / SHA-256, raw 64-byte `r||s` signatures (128 hex characters), deterministic (RFC 6979).
  Signed bytes are the UTF-8 of the 64-character hex string of `record_hash`, never the raw digest.
- `src/audit.py`: records gain `seq`, `key_id` (hashed) and `signature` (not hashed). Every 10th record is a heartbeat.
  `verify_audit_chain` returns `seq_ok`, `signatures_valid`, `first_bad_seq`, `first_bad_signature_event_id`.
- `src/anchor.py`: a signed checkpoint (Merkle root over the `record_hash` bytes) that catches tail truncation.
- `src/extract.py::sensor_flags` and two Sigma rules: camera freeze (replayed feed) and visibility collapse (blinding).
- Scenarios six: `audit_tamper` edits `actor_id` at record 30 after hash and sign; `log_truncation` writes the checkpoint
  from the intact log, then deletes the last 8 records; `camera_freeze` hides a fall behind a frozen feed.
- `web/chain.js`: the same checks in the browser with WebCrypto only (no fetch, no external request).
- Parity: `tests/test_web_chain_parity.py` runs both verifiers over 34 chain cases and 16 checkpoint cases and compares every field.

## What the signatures do and do not prove

The signing key is **INSECURE** and public: `keys/dev/INSECURE-ec-p256-private.pem` is committed so builds reproduce.
A green tick shows the verification code works and that someone without the key cannot forge records. It does not show
who wrote the log. See `keys/dev/INSECURE-DEV-KEYS.md` and threat T11. Tail truncation leaves `seq_ok` true; only the anchor
catches it, and the anchor is only as safe as where it is stored (simulated here).

## Rulings

Each row is a decision taken without asking, with what it costs if it was wrong.

| # | Ruling | Why | Cost if wrong |
| --- | --- | --- | --- |
| R1 | parity-before-emit: hoisted Task 4's canonicalize-int + parity cases into the first commit (fb274c0), before audit.py emits seq | spec Task order puts audit emit first, spec Review Focus says parity first | one extra commit |
| R2 | cryptography pinned ==50.0.2 (published 2026-09-30, >7 days); native deterministic_signing=True works so no RFC 6979 code; RFC 6979 A.2.5 vectors ("sample","test") pass natively in tests/test_signing.py | spec decision 3 | depends on OpenSSL-backed determinism in the wheel |
| R3 | n_events counts ALL records incl. heartbeats; every 10th record (seq%10==0) is a heartbeat stamped with previous record's time; BREACH_MIN_EVENTS adjusted (insider 38, bulk 33, break_glass 8) | spec says heartbeat "every 10 records" | counts differ from Phase 3 (clean_catch 62 incl. 6 heartbeats) |
| R4 | signatures verified over the RECOMPUTED record_hash (not the stored one) | otherwise an edit after hash+sign would keep a valid signature, contradicting spec decision 10 (audit_tamper breaks hash AND signature) | none |
| R5 | valid = hash chain AND seq_ok AND signatures_valid (fail closed); verified_count/broken_at_event_id keep Phase 2 meaning (hash/link only); detect.py names broken_at_event_id or first_bad_signature_event_id | spec Review Focus | recomputed-chain log has verified_count full but valid false |
| R6 | first_bad_seq = the EXPECTED seq at the first violation (deleted record 25 -> 25) | spec says int\|None only | none |
| R7 | floats/bools in any hashed field fail closed in Python (JS cannot distinguish 1.0 from 1 after JSON.parse, so Python is the gate; build script validates before embedding) | parity | JS alone cannot reject "seq": 1.0 |
| R8 | SYSTEM_ACTIONS heartbeat/camera_freeze/visibility_collapse allowed by log_access_event; sensor events role "edge_sensor", ward SYS room SYS-00 | spec leaves role/room open | none |
| R9 | until Task 4 the JS parity test compares hash-chain fields only (verifiedCount, brokenAtEventId); full valid/seq/signature parity restored in Task 4 | JS has no signature verify yet | Task 1 commit alone has weaker JS parity |
| R10 | checkpoint signs the merkle_root hex string only (spec: "signs the root"); last_seq/n_records are bound indirectly because a forged checkpoint either keeps the signed root (mismatch vs truncated log) or changes it (bad signature) | spec | last_seq itself is unsigned metadata |
| R11 | anchor reasons are a list (reasons) with a primary (reason) by severity; added malformed_checkpoint; truncation yields {tail_truncated, seq_gap, merkle_mismatch} plus missing_heartbeat_seqs=[60] | spec Task 3 "assert all three" | none |
| R12 | anchor failure on an otherwise valid chain becomes the existing chain_integrity_failure meta event (broken_at_event_id "anchor:<reason>") so the same Sigma rule + T1070 incident fires; verify_audit_chain.valid is NOT changed by the anchor | demo needs a detection for truncation | rule name says "chain" though cause is anchor |
| R13 | a scenario may ship its own chain_checkpoint.json (log_truncation); report.py copies it instead of re-deriving; other scenarios checkpoint the log as it is (audit_tamper's stored hashes are unchanged by the field edit, so it is anchored=true by design) | spec decision 10 | none |
| R14 | spec numbers T7=tail deletion, T8=recomputation, but docs/THREAT_MODEL.md (Phase 2) has T7=recompute, T8=tail; kept the repo's numbering and updated both rows; new T11 (key custody), T12 (sensor spoofing); T9/T10 already exist | docs are the source of truth, tests cross-check them | spec wording differs |
| R15 | fixtures' hold() segments repeat coordinates EXACTLY, so every normal clip would be flagged as a freeze; scenarios pass poses through live() (deterministic +-0.002 jitter) except camera_freeze's frozen segments; sensor_flags compares at the 01_extract 4-decimal precision | spec says "the synthetic fixture supports this" but did not foresee false positives | pose coordinates of the 4 older scenarios changed slightly |
| R16 | visibility_collapse = trailing 5-frame mean visibility <0.3 for >=10 consecutive frames; no collapse scenario (rule covered by tests), spec only asks for two scenarios | spec leaves window open | sensor_blinding not demonstrated in the demo |
| R17 | camera_freeze scenario: ground_truth_fall True but the frozen feed shows only a standing person, so decision is no_fall (a missed fall) | story shows why sensor-plane detection matters | eval stage shows a false negative on purpose |
| R18 | ATT&CK mappings for sensor rules are best-fit analogies (T1565.002, T1499) with ATLAS AML.T0015 in new optional atlas_id/atlas_name catalog fields (both or neither) | catalog schema is ATT&CK-only, spec allows atlas_id | ATT&CK ids are lab choices, flagged as such in THREAT_MODEL |
| R19 | sensor events: actor sys-edge-01, role edge_sensor, SYS/SYS-00, timestamp BASE_DAY+9h+start_frame/fps, event ids evt-sensor-<kind>-NN, appended by the scenario builder after detection on the generated pose.csv | spec leaves open | none |
| R20 | build_web_demo.py scenario tuple and four hardcoded node/python assertions migrated to six in Task 3 so each commit stays green | user instruction | none |
| R21 | integers in hashed fields are limited to the JavaScript safe range (abs <= 2**53-1) in BOTH languages: src/audit.py::_hashable and web/chain.js::canonicalize; the build script refuses anything larger | otherwise Python hashes a 2**60 seq that JavaScript cannot represent | a record with a huge integer field is invalid even though Python could hash it |
| R22 | the browser gets the public key as SPKI base64 (the PEM body, no re-encoding) in the bundle's `signing` block, read by stdlib in scripts/build_web_demo.py; the private key is never embedded (a test greps the page for it) | WebCrypto importKey('spki') takes DER, and the web CI job needs no crypto library to build | the page carries the key id and an `insecure: true` flag the spec did not ask for |
| R23 | the CI `web` job now installs cryptography==50.0.2 next to PyYAML==6.0.4 | the build script imports src.audit, which imports src.signing | one more pinned install in the job |
| R24 | web verifyChain without a signer fails closed (signaturesValid false, valid false); verifyCheckpoint without a signer reports bad_signature | a missing key must never read as a pass | callers must import the signer first (importSigner) |
| R25 | tamper control is a selector (edit one record / delete the last 8 records) over the same in-memory copy; deleted blocks stay listed, struck through; the chip text separates 'chain intact, anchor broken' from 'chain broken'; every browser-check sentence says the dev key is INSECURE | spec Task 4 UI list | the page has one more control |
| R26 | docs/PHASE3.md statements that are no longer true (four scenarios, strings-only records, 'no external anchor') carry a Phase 4 pointer instead of being rewritten | Phase 3 notes stay a record of what Phase 3 shipped | a reader must follow the pointer |
| R27 | an intermittent 'Not checked yet' seen while walking the page by script was the script clicking the stage rail before the tab switch finished (stage still 1, where that chip text is correct); with a short settle delay all six scenarios verify | root-caused in the browser, no code change | none |

## Verifying it yourself

```
python -m pytest -q
node --test tests/web/test_*.mjs
node scripts/check_external_refs.mjs
python scripts/build_web_demo.py && git diff --exit-code web/index.html
```

## Limits

- Python is the gate for floats and booleans: JavaScript cannot tell `1.0` from `1` after `JSON.parse`.
- Only an exactly repeated frame counts as a freeze; a replay that keeps its jitter passes.
- There is no visibility-collapse scenario; that rule is covered by tests only.
- `camera_freeze` ends in a missed fall on purpose, to show why the sensor plane needs its own detection.
- No per-task reviewer subagents were run for this phase; the work was done inline and is meant for an independent audit.
