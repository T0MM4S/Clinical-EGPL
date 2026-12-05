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
