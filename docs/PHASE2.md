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

