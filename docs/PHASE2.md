# Phase 2 charter and ledger

Phase 2 hardens the Phase 1 pipeline (`phase-1-complete`, commit `82f9de2`): model integrity, a tamper-evident
audit log, role-aware detection rules, an incident builder, and security CI. The original Phase 2 plan document
was never supplied; this work follows the amendment prompt's contracts, and every gap is recorded under Rulings.

## Phase 1 invariants that must not regress

- Zero raw-video persistence: only landmark rows are ever written.
- MediaPipe Tasks API (`PoseLandmarker`), `RunningMode.VIDEO`, CPU only, SHA-256 model pinning.
- Byte-for-byte determinism, enforced by the drift tests `test_committed_scenario_inputs_match_the_builder` and
  `test_committed_checkpoints_match_a_fresh_export`.
- Strict input validation: finite positive fps, strict bools, timezone-aware timestamps, `<WARD>-<NN>` room ids.
- Exactly six checkpoints per scenario (`01_extract.json` to `06_report.json`). A seventh file only if a new
  checkpoint type is added deliberately. Phase 2 adds none.

## Interfaces (final)

| Function | Signature |
| --- | --- |
| `src/extract.py` | `verify_model_digest(model_path: str, expected_sha256: str) -> None` |
| `src/audit.py` | `log_access_event(log_path, event_id, actor_id, role, assigned_ward, room_id, action, resource, timestamp=None, incident_id=None) -> None` |
| `src/audit.py` | `generate_synthetic_access_log(log_path, n_events, seed, breach_mode="none") -> None` |
| `src/audit.py` | `verify_audit_chain(log_path: str) -> dict` (`valid`, `verified_count`, `broken_at_event_id`) |
| `src/detect.py` | `run_sigma_rules(log_path: str, rules_dir: str) -> list[dict]` |
| `src/investigate.py` | `build_incident(matches, events, chain_status=None) -> dict` |

Record keys, in order: `event_id, timestamp, actor_id, role, assigned_ward, room_id, action, resource, incident_id, prev_hash, record_hash`.

## Disposition of Phase 1's eight deferred minors

| # | Item | Disposition |
| --- | --- | --- |
| 1 | `extract`: mid-stream read failure treated as end of file | Absorbed in Task 2 |
| 2 | `extract`: pre-existing output left behind on failure | Absorbed in Task 2 |
| 3 | `extract`: NaN landmarks written to CSV | Absorbed in Task 2 |
| 4 | `detect`: events sharing an `event_id` collapsed; missing `event_id` on correlation matches | Absorbed in Task 4 |
| 5 | `extract`: gap between hashing and loading the model | Absorbed in Task 2 (loads the verified bytes) |
| 6 | `classify`: lying-down state across occlusion gaps, duplicate rows, bare `KeyError` on missing columns | Scheduled for a dedicated post-Phase-2 cleanup pass: `classify.py` is not otherwise touched by Phase 2 |
| 7 | `evaluate`: inflated false-alarm rate for near-zero footage | Scheduled for the same post-Phase-2 pass: `evaluate.py` is not otherwise touched |
| 8 | `evaluate`: process-wide `MLFLOW_ALLOW_FILE_STORE` import side effect | Scheduled for the same post-Phase-2 pass |

## Rulings (SDD ledger)

- Task 2: Ruling: `verify_model` was replaced by `verify_model_digest(model_path, expected_sha256) -> None` and not kept as a wrapper — the amendment asks for one verifier, and nothing else called the old name — if wrong, an external caller of `verify_model` breaks (none in this repo).
- Task 2: Ruling: TOCTOU is closed, not just fail-closed. The detector reads the model once, hashes those bytes, and passes the same bytes to `PoseLandmarker` through `model_asset_buffer`, so the file cannot change between check and load. Covered by `test_detector_loads_verified_bytes_not_the_path`. If wrong, a mediapipe version without buffer loading would need a verified temp file instead.
- Task 2: Ruling: a read that stops before the container's reported frame count raises `ValueError` (truncated). Containers that report 0 or an inexact count skip the check. If wrong, a codec with an inflated frame count would reject good video; the mp4v clips used here report exact counts.
- Task 2: Ruling: any failure deletes `output_path`, including a file that existed before the call, so a failed run never leaves stale landmarks that look current. If wrong, a caller who relied on keeping the old file after a failed re-extract loses it.
- Task 2: absorbed deferred minors 1, 2, 3 and 5. Mutation checks (guard removed) fail the truncation and NaN tests.
- Task 3: Ruling: `record_hash = SHA-256(prev_hash + canonical_json)`; the previous hash is inside the digest so each record is bound to its position — if wrong, only the verifier and tests change.
- Task 3: Ruling: `chain_status` reaches the incident builder by `report.py` calling `verify_audit_chain` directly and passing the dict on (Task 5); `detect.py` runs its own check in Task 4 for the synthetic meta-tamper match.
- Task 3: Ruling: `log_access_event` refuses to append to a log whose last record has no `record_hash` (ValueError), so a legacy or broken log cannot be silently extended.
- Task 3: the chain follows file order, not timestamp order; scenario alert-view events are appended after the sorted generator output and remain valid.
- Task 3: migrated test_audit key/schema assertions and test_report audit assertions; scenarios and checkpoints regenerated; the byte-for-byte drift tests pass.
- Task 4: Ruling: one combined bulk rule (alerts + pose views, gte 20 in 5 min) instead of separate thresholds; the calibration test shows the largest normal burst on 30 seeds at 200 and 1000 events stays under 20 — if wrong, a very busy real ward would need separate per-action thresholds.
- Task 4: Ruling: break-glass threshold is gte 5 in 1 hour, set above the calibrated normal maximum (test across 30 seeds, two sizes) — if wrong, calibration on real traffic would move it.
- Task 4: Ruling: charge nurses cross wards in 25% of normal events so the exemption is exercised; every oracle that counts off-ward events excludes charge_nurse.
- Task 4: Ruling: `breach` was removed outright (not deprecated) in favour of `breach_mode`; per-mode minimums are in `BREACH_MIN_EVENTS` (insider 35, bulk_exfil 30, break_glass 8, audit_tamper 5).
- Task 4: Ruling: the audit_tamper generator edits the middle record's `actor_id` after hashing; the rest of the chain stays internally consistent, so verification fails at exactly that record.
- Task 4: Ruling: `detect.py` rejects a log line with no `event_id` (ValueError naming the line) and dedupes matches by event identity, so two distinct events sharing an `event_id` are both reported (deferred minor 4). `report.py` enriches matches by `event_id` first-occurrence; synthetic matches get `synthetic: true` and null fields.
- Task 4: precision and recall of 1.0 against injected labels is by construction (synthetic generator vs rules); the caveats say so and it is not a performance claim.
- Task 5: Ruling: `chain_status` is delivered by `report.py` calling `verify_audit_chain` once and passing the dict to both the audit checkpoint (`hash_chain`) and `build_incident`; `detect.py` keeps its own internal check only to inject the meta-tamper event.
- Task 5: Ruling: `build_incident` returns None when nothing matched (clean scenarios have `incident: null`); severity is the highest catalog level among matched rules.
- Task 5: Ruling: the timeline is every matched event plus any event by an affected actor within ±5 minutes of a matched event, deduplicated and sorted by timestamp then event_id; synthetic matches appear as `synthetic: true` entries (null timestamp) at the end. Affected actors come from real matched events only.
- Task 5: Ruling: `incident_id` is `INC-` plus the first 12 hex of a SHA-256 over the matched rule titles and event ids, so it is deterministic and byte-for-byte exports stay reproducible. The audit log's `incident_id` field stays null in generated logs; nothing writes it back.
- Task 5: the fourth scenario `audit_tamper` was added to the builder, `SCENARIOS`, committed checkpoints and the parametrized report tests.
- Task 6: Ruling: the model stays committed (5.8 MB) and `models/README.md` was corrected to say so; `.gitignore` never listed it. A fresh clone and the CI runner need no download step. If wrong, a licence or size concern would mean switching to a documented manual download.
- Task 6: Ruling: CI runs Python 3.13, bandit at `-ll` (medium and above; one low-severity note is reported but does not fail), and `pip-audit -r requirements.txt` with no ignore list, because the pinned runtime dependencies had no known advisories on 2026-12-05. If wrong, a new advisory fails CI until the pin is upgraded or an ignore is added with a justification.
- Task 6: Ruling: the forbidden-name scan (`scripts/scan_forbidden.sh`) reads names from `$FORBIDDEN_NAMES` (secret, falling back to a repository variable). It fails closed (exit 2) on an empty list, never prints a name (only paths, line numbers, short hashes), and scans tracked file contents, tracked paths, and every commit's message, author and committer across all refs. The workflow skips it only for fork pull requests, which cannot read secrets. If wrong, the secret must be set before the first CI run or the step fails.
- Task 6: history was checked before any push: all commits carry the author and committer `T0MM4S <T0MM4S@users.noreply.github.com>`, and no forbidden string appears in any file or message, so no `git filter-repo` rewrite was needed. Nothing has been pushed.

## Self-review checklist (author only; no independent reviewer was run)

| Check | Result |
| --- | --- |
| Full suite | 323 passed |
| Drift tests (committed inputs and checkpoints match a fresh build) | pass |
| Exactly six checkpoints per scenario, four scenarios | pass |
| Zero raw-video persistence, `raw_frames_persisted == 0` | pass |
| `bandit -r src -ll` | no medium or high findings |
| `pip-audit -r requirements.txt` | no known vulnerabilities |
| Forbidden-name scan over files, paths and all commits | clean |
| No remaining `breach=` callers | only the test asserting it is refused |
| Threat model rule table, files and MITRE ids match `docs/rule_catalog.yml` | enforced by test |
| Precision and recall of 1.0 on injected labels | by construction on synthetic data; stated in the caveats |
