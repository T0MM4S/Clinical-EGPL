# Threat Model: Clinical Edge Privacy Lab

Scope: the Phase 1 + Phase 2 pipeline in this repository, run on **synthetic data only**. This is a demonstration
of method. It is not an assessment of any company's systems and makes no HIPAA or other compliance claim.

## Assets

| Asset | Why it matters |
| --- | --- |
| Pose landmarks (CSV) | The only patient-derived data kept. Raw video is never persisted. |
| Access audit log (JSONL) | Evidence of who viewed which alerts and pose data. |
| Pose model file | A swapped model silently changes what the detector sees. |
| Detection rules | A weakened rule is a silent blind spot. |

## Data flow and trust boundaries

```
video -> [extract] -> landmarks -> [classify] -> alerts -> [audit log] -> [detect] -> [investigate] -> [report]
          ^ model integrity check     privacy boundary:      ^ hash chain      ^ Sigma rules   ^ MITRE + actions
            (digest-verified bytes)   frames discarded here
```

Boundary 1 is the video-to-landmark step: nothing past `src/extract.py::extract_pose_sequence` holds an image.
Boundary 2 is the audit log: after it is written, its integrity is checked by `src/audit.py::verify_audit_chain`.

## Threats and controls

| ID | Threat | Mitigating control | Detection | Residual risk |
| --- | --- | --- | --- | --- |
| T1 | Pose model file swapped for a malicious one | `src/extract.py::verify_model_digest`; the detector loads the exact bytes it verified | none needed (load fails closed) | Someone who can edit the pinned digest in code. Covered only by code review. |
| T2 | Raw video or frames persisted | `src/extract.py::extract_pose_sequence` discards each frame; tests assert only landmark rows are written | none | Frames exist briefly in process memory. |
| T3 | Insider browses patients outside their assigned ward | `src/audit.py::log_access_event` records every access | Off-Ward Access To Patient Monitoring Data | Charge nurses are exempt by design; legitimate cover looks the same as misuse. |
| T4 | Insider bulk-collects alerts or pose data | `src/audit.py::log_access_event` | Bulk Telemetry Exfiltration By One Account | Thresholds are calibrated on synthetic traffic only. A slow scrape stays under them. |
| T5 | Emergency override (break-glass) abused | `src/audit.py::log_access_event` | Repeated Break-Glass Access By One Account | A single abusive override is not flagged. |
| T6 | Audit log edited, reordered, or interior records deleted | `src/audit.py::verify_audit_chain`; `src/detect.py::run_sigma_rules` injects a synthetic event when the chain breaks | Audit Log Chain Integrity Failure | See the tamper-evidence scope below. |
| T7 | Attacker with write access rewrites the log and recomputes the chain | none | none | **Not mitigated.** |
| T8 | Final trailing record deleted | none | none | **Not detectable** without an external anchor. |
| T9 | Vulnerable or malicious dependency | `.github/workflows/security-ci.yml` runs bandit and pip-audit; `requirements-dev.txt` pins tools | CI failure | Advisories published after the last CI run. |
| T10 | Calibration on synthetic data mistaken for real-world performance | `src/report.py::export_checkpoints` states caveats in every checkpoint | none | Readers who skip the caveats. |

## Tamper-evidence scope (read this before relying on the audit log)

Each record's `record_hash` is `SHA-256( prev_hash + canonical_json )`, where `canonical_json` is
`json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` over every field except
`prev_hash` and `record_hash`. The first record's `prev_hash` is the **genesis value** `"0" * 64` (64 zeros);
verifiers treat that exact value as the chain root.

The chain **detects casual editing, deletion, or reordering of interior records.**

The chain **cannot**:

- stop an attacker with write access from recomputing the chain forward from a modified record, and
- detect deletion of the final, trailing record, because nothing after it refers to it. Detecting that needs an
  external checkpoint or anchor (for example the head hash stored somewhere the log writer cannot edit). That is
  not built in Phase 2.

Appends assume a single writer. Concurrent writers can interleave and break the chain.

## Roles and access model

`ROLES = ("nurse", "physician", "virtual_sitter", "charge_nurse", "secops_admin")` in `src/audit.py`.

Only `charge_nurse` is exempt from `off_ward_access.yml`; every other role (nurse, physician, virtual_sitter, secops_admin) is subject to it.

`off_ward_access.yml` intentionally selects only `view_alert` and `view_pose`, not `break_glass`, because
`break_glass` events are governed by `break_glass_abuse.yml`.

## Detection rules

Mappings to MITRE ATT&CK and the recommended analyst action live in one place, `docs/rule_catalog.yml`, which
`src/investigate.py::build_incident` reads. A test checks that this table and the rule files agree with it.

| Rule file | Title | MITRE | Level |
| --- | --- | --- | --- |
| `detection-rules/off_ward_access.yml` | Off-Ward Access To Patient Monitoring Data | T1078 Valid Accounts | medium |
| `detection-rules/bulk_telemetry_exfiltration.yml` | Bulk Telemetry Exfiltration By One Account | T1213 Data from Information Repositories | high |
| `detection-rules/break_glass_abuse.yml` | Repeated Break-Glass Access By One Account | T1548 Abuse Elevation Control Mechanism | high |
| `detection-rules/audit_tamper_or_telemetry_drop.yml` | Audit Log Chain Integrity Failure | T1070 Indicator Removal | critical |

## Out of scope for Phase 2

- Heartbeat-gap or telemetry-drop detection: there is no heartbeat in the log schema or generator. The fourth rule
  is scoped to chain integrity failure only. Heartbeat telemetry is Phase 3.
- External anchoring of the chain head, multi-writer locking, and calibration on real traffic.
