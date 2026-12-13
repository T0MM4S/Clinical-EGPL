# Threat Model: Clinical Edge Privacy Lab

Scope: the Phase 1 to Phase 4 pipeline in this repository, run on **synthetic data only**. This is a demonstration
of method. It is not an assessment of any company's systems and makes no HIPAA or other compliance claim.

## Assets

| Asset | Why it matters |
| --- | --- |
| Pose landmarks (CSV) | The only patient-derived data kept. Raw video is never persisted. |
| Access audit log (JSONL) | Evidence of who viewed which alerts and pose data, plus heartbeats and sensor anomalies. |
| Chain checkpoint (JSON) | A signed Merkle root and tail that lets truncation of the log be noticed. |
| Signing key | Whoever holds it can forge records and checkpoints. The one in this repo is public (T11). |
| Pose model file | A swapped model silently changes what the detector sees. |
| Detection rules | A weakened rule is a silent blind spot. |

## Data flow and trust boundaries

```
video -> [extract] -> landmarks -> [classify] -> alerts -> [audit log] -> [detect] -> [investigate] -> [report]
          ^ model integrity check     privacy boundary:      ^ hash chain      ^ Sigma rules   ^ MITRE + actions
            (digest-verified bytes)   frames discarded here
```

Boundary 1 is the video-to-landmark step: nothing past `src/extract.py::extract_pose_sequence` holds an image.
Boundary 2 is the audit log: after it is written, its integrity is checked by `src/audit.py::verify_audit_chain`, and its tail is anchored by `src/anchor.py::verify_chain_checkpoint`.

## Threats and controls

| ID | Threat | Mitigating control | Detection | Residual risk |
| --- | --- | --- | --- | --- |
| T1 | Pose model file swapped for a malicious one | `src/extract.py::verify_model_digest`; the detector loads the exact bytes it verified | none needed (load fails closed) | Someone who can edit the pinned digest in code. Covered only by code review. |
| T2 | Raw video or frames persisted | `src/extract.py::extract_pose_sequence` discards each frame; tests assert only landmark rows are written | none | Frames exist briefly in process memory. |
| T3 | Insider browses patients outside their assigned ward | `src/audit.py::log_access_event` records every access | Off-Ward Access To Patient Monitoring Data | Charge nurses are exempt by design; legitimate cover looks the same as misuse. |
| T4 | Insider bulk-collects alerts or pose data | `src/audit.py::log_access_event` | Bulk Telemetry Exfiltration By One Account | Thresholds are calibrated on synthetic traffic only. A slow scrape stays under them. |
| T5 | Emergency override (break-glass) abused | `src/audit.py::log_access_event` | Repeated Break-Glass Access By One Account | A single abusive override is not flagged. |
| T6 | Audit log edited, reordered, or interior records deleted | `src/audit.py::verify_audit_chain` checks hashes, links, signatures and `seq`; `src/detect.py::run_sigma_rules` injects a synthetic event when the chain breaks | Audit Log Chain Integrity Failure | See the tamper-evidence scope below. |
| T7 | Attacker with write access rewrites the log and recomputes the chain | Every record carries an ECDSA P-256 signature over its `record_hash` (`src/signing.py::get_dev_signer`); `src/audit.py::verify_audit_chain` verifies each signature against the recomputed hash | Audit Log Chain Integrity Failure | **Mitigated with caveats.** An attacker without the signing key cannot produce valid signatures. The key in this repo is public by design (T11), so the protection is only as good as key custody. |
| T8 | Final trailing records deleted | Signed external checkpoint with a Merkle root over every `record_hash` (`src/anchor.py::verify_chain_checkpoint`); heartbeats every 10 records make a missing tail visible | Audit Log Chain Integrity Failure (the anchor failure feeds the same rule) | **Mitigated with caveats.** The chain alone still cannot see a deleted tail, because the survivors stay contiguous and correctly signed. Only a checkpoint stored where the log writer cannot edit it catches this, and that storage is simulated here. |
| T9 | Vulnerable or malicious dependency | `.github/workflows/security-ci.yml` runs bandit and pip-audit; `requirements-dev.txt` pins tools | CI failure | Advisories published after the last CI run. |
| T10 | Calibration on synthetic data mistaken for real-world performance | `src/report.py::export_checkpoints` states caveats in every checkpoint | none | Readers who skip the caveats. |
| T11 | Signing key compromised or, as here, public | `keys/dev/INSECURE-ec-p256-private.pem` is committed on purpose so builds are reproducible; the `Signer` interface in `src/signing.py` is where a TPM, HSM or KMS would plug in | none | **Key compromise voids non-repudiation.** Anyone who can read this repository can forge a valid signature, so signatures here prove integrity only against parties without key access. Production custody is simulated, not built. |
| T12 | Sensor spoofing: a frozen or replayed camera feed, or a blinded camera | `src/extract.py::sensor_flags` flags 15 or more identical frames and a collapse of mean visibility; the anomalies are written to the audit log as `camera_freeze` and `visibility_collapse` events | Repeated Camera Freeze Suggests Replayed Feed; Repeated Visibility Collapse Suggests Sensor Blinding | Only an exactly repeated frame is caught: a replay that keeps its recorded jitter, a slow substitution, or an attacker who also controls the edge device's log all pass. Thresholds are calibrated on synthetic clips. |
| T13 | Supply chain: the pose model or the Sigma rule pack is swapped, or swapped together with its hash (ATLAS AML.T0010 ML Supply Chain Compromise, a best-fit lab analogy) | `src/manifest.py::verify_model_manifest` runs before the shipped model is read and `src/manifest.py::verify_rulepack_manifest` before any rule is parsed. Each checks the file hash against a manifest **signed with the Phase 4 `Signer`** (signature over the hex SHA-256, rule pack over the canonical JSON of its sorted file list), so rewriting the file, the hash and the manifest's `sha256` still fails the signature. It also fails closed on a missing manifest, a key id outside `trust/key_ids.json`, a changed, deleted or unlisted rule file, and a manifest hash that disagrees with the `MODEL_SHA256` pin. `tests/test_manifest.py` pins each case and a drift test fails if a committed manifest is stale | none | **Same key custody caveat as T11:** the dev key is public, so an attacker who reads the repository can re-sign a swapped file. The trust file is a plain set of key ids; rotation means editing it, and there is no expiry or revocation window. Custom model paths and rule directories are checked only when the caller names a manifest, so the check protects the shipped files, not an arbitrary path. |

## Tamper-evidence scope (read this before relying on the audit log)

Each record's `record_hash` is `SHA-256( prev_hash + canonical_json )`, where `canonical_json` is
`json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` over every field except
`prev_hash`, `record_hash` and `signature`. `seq` and `key_id` are hashed. The first record's `prev_hash` is the
**genesis value** `"0" * 64` (64 zeros); verifiers treat that exact value as the chain root. Each record's
`signature` is an ECDSA P-256 signature (raw 64-byte `r || s`, hex) over the hex string of its `record_hash`.

The chain **detects casual editing, deletion, or reordering of interior records**, and the signatures and `seq`
turn that from tamper-evident into tamper-resistant **under one assumption: the signing key stays out of the
attacker's hands.** The dev key in this repository is public (T11), so that assumption is simulated.

The chain still **cannot**, on its own:

- detect deletion of the final, trailing record. The surviving records stay contiguous and correctly signed, so
  `verify_audit_chain` reports `valid` and `seq_ok` as true. Only the signed external checkpoint catches it
  (`src/anchor.py`), together with the missing heartbeat. A checkpoint stored next to the log is only as safe as
  the log, so real deployments must keep it elsewhere.
- stop a holder of the signing key from recomputing the chain and signing it again.

Before Phase 4 the chain could not stop an attacker from recomputing the chain forward from a modified record.
That is now stopped by the signatures, with the key-custody caveat above.

The demo page repeats these checks in the browser (`web/chain.js`, WebCrypto only) against the same INSECURE public
key and the checkpoint embedded in the page. The page and the checkpoint come from one build, so a browser check shows
the code agrees with Python, not that the page was served by a trustworthy party. Floats and booleans are rejected by
Python and the build script; JavaScript cannot tell `1.0` from `1`.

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
| `detection-rules/camera_freeze_replay.yml` | Repeated Camera Freeze Suggests Replayed Feed | T1565.002 Data Manipulation - Transmitted Data Manipulation; ATLAS AML.T0015 Evade ML Model | high |
| `detection-rules/sensor_blinding.yml` | Repeated Visibility Collapse Suggests Sensor Blinding | T1499 Endpoint Denial of Service; ATLAS AML.T0015 Evade ML Model | medium |

The two sensor-plane mappings are best-fit analogies chosen by the lab, not endorsed classifications.

## Out of scope

- Real key management, attribute-based access control, crypto-shredding, SBOM or provenance attestation, and any
  real backend, endpoint or database. Those need real data and belong to a productization phase.
- Multi-writer locking and calibration on real traffic.
