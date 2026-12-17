# Clinical-EGPL - Patient Safety AI Lab

A fall-detection pipeline with a hard privacy boundary, a signed and hash-chained audit trail, and detection rules that span the access log, the sensor plane, and the log's own integrity.

Built end to end — data pipeline, cryptography, detection engineering, and the interactive demo itself — as a security and AI engineering lab project. Every number in the demo comes from this repo's own committed fixture data and a reproducible build; nothing is mocked.

**This project uses public and synthetic data only, at lab scale. It is not a clinical device, and it is not an assessment of any company's live systems.**

## See It Running

- **Polished showcase:** [clinical-egpl.vercel.app](https://clinical-egpl.vercel.app) — the same fixture data in this repo, replayed stage by stage, with a live verifier that recomputes every hash in your browser.
- **Run it yourself:** clone this repo and serve `web/index.html` locally (see **Running Locally** below) to see the original demo exactly as this repo's own build script produces it, nothing added, nothing polished on top.

## Why This Exists

Most camera-based fall-detection systems process raw video. This project does something different on purpose: it keeps only the body-position data extracted from each frame, never the frame itself, and it logs its own usage so misuse can be caught. The result is one coherent system instead of two disconnected demos — a privacy-first, pose-only fall detector feeding a self-auditing, cryptographically signed access log that security rules monitor for misuse across three separate planes: who accessed what, whether the sensor itself was tampered with, and whether the log telling you all of this is still trustworthy.

## Architecture

One pipeline, six stages, run for every scenario:

```
pose input -> EXTRACT -> CLASSIFY -> EVALUATE -> AUDIT -> DETECT -> REPORT
```

- **Extract** — pose landmarks only (hip/shoulder means and visibility), via a locally verified MediaPipe Tasks model. The raw frame is discarded in memory immediately after. This is the privacy boundary.
- **Classify** — a transparent, rule-based fall classifier (hip/shoulder velocity and time-on-ground), not a trained black box, so its reasoning can be stated plainly.
- **Evaluate** — honest metrics (sensitivity, specificity, false alarms per hour of footage, with sample-size caveats), logged to MLflow's local file store for full reproducibility.
- **Audit** — every access to monitoring data becomes a signed, hash-chained log record. Tampering with one record is designed to be detectable; tampering with the chain's tail (deleting the end of the log) is additionally caught by a separate signed Merkle checkpoint.
- **Detect** — Sigma detection rules, evaluated in Python via `pySigma`, spanning three planes: access-log misuse, sensor-plane attacks (a frozen or replayed camera feed, a collapsed visibility window), and the audit chain's own integrity.
- **Report** — a signed checkpoint per scenario, correlating multi-stage attacks across planes into one incident instead of several disconnected alerts, and exporting the exact data the web demo animates.

## The Six Phases

### Phase 1 — Core Pipeline
The foundation: pose extraction via MediaPipe's Tasks API (not the legacy `solutions.pose` API, so everything runs fully offline and CPU-only), the rule-based fall classifier, an MLflow-backed evaluation harness, a synthetic access-log generator, Sigma-based detection via `pySigma`, and a checkpoint exporter producing the per-stage JSON each later phase and the web demo consume. Built test-first throughout.

### Phase 2 — Security Hardening
Turned the pipeline into a small Clinical Edge Privacy and Detection Engineering Lab. Added: a threat model mapping real breach vectors to MITRE ATT&CK techniques and HIPAA Security Rule technical safeguards (with an explicit non-compliance disclaimer — this demonstrates HIPAA-*aware* engineering, not a compliance attestation); SHA-256 model supply-chain verification with the digest checked against the model's bytes before any inference runs; a hash-chained audit log with record-level tamper detection; role-based access rules (nurse, physician, virtual sitter, charge nurse, secops admin) feeding four Sigma detections with deliberate false-positive exemptions (a charge nurse's legitimate cross-ward access doesn't fire; a documented break-glass override doesn't fire); an automated incident-investigation generator; and a security CI pipeline (`bandit`, `pip-audit`).

### Phase 3 — Interactive Web Demo
The pipeline's results, animated. A build script bundles the real checkpoint JSON into one self-contained static page — no server, no external network calls, no live camera inference (the hosting environment can't load a live model from the browser anyway, and a static replay of real data is more reliable than a live demo dependent on the viewer's webcam). A stage-playback state machine and a skeleton renderer (drawing exactly what the classifier evaluates: the hip/shoulder torso segment and a visibility indicator, not an invented full skeleton), a live hash-chain ledger that re-verifies the chain client-side using the Web Crypto API, a tamper simulator that cascades a visible break through every subsequent block, a Sigma alert and incident panel, and a fixed honesty banner stating the data's real limits.

### Phase 4 — Adversarial Resilience
Closed two residual gaps the Phase 2 threat model had documented honestly rather than hidden. Audit records are now ECDSA P-256 signed, with deterministic (RFC 6979) signing so every build stays byte-reproducible. A signed Merkle checkpoint anchors the chain's tail, catching the one attack a pure hash chain cannot: deleting the end of the log. Sensor-plane detection was added — a frozen or replayed camera feed, a collapsed visibility window — feeding the same audit chain and the same Sigma rules, no parallel detection path. Six scenarios, independently audited, with every cross-language (Python/JavaScript) cryptographic claim verified for real rather than assumed.

### Phase 5 — Correlation, Supply-Chain Integrity, and Web Hardening
Three workstreams. First, cross-plane kill-chain correlation: a multi-stage attack spanning access, sensor, and integrity planes within a time window becomes one high-severity incident instead of three independent alerts, proven with a seventh `kill_chain` scenario. Second, honest adversarial evasion testing — several evasion techniques were tried against the detections, and the real, observed outcomes were documented rather than only reporting successes: a sufficiently jittered frozen feed does evade the freeze rule; short, repeated visibility drops can evade detection because a rolling mean lags the true collapse; sufficiently slow break-glass abuse (just under both a count and a timing threshold) stays hidden. These are documented as accepted, known gaps, not fixed by quietly tuning thresholds after the fact. Third, signed model and rule-pack manifests, closing a supply-chain gap a static hash alone can't: a compromised distribution channel swapping a model (or rule pack) and its hash together, mapped to MITRE ATLAS AML.T0010. The web demo's Content-Security-Policy was hardened with per-build hashes for any genuinely inline script, while correctly keeping `'self'` for the demo's own separate local script and style files.

### Phase 6 — Final Hardening, Polish, and Outreach Readiness
Integrated Phase 5's CSP work into the live demo with a real-browser verification pass across every scenario, finished the animation and interaction polish across all seven scenarios (watchable-pace playback, cascading tamper visuals, keyboard support, `prefers-reduced-motion` respected throughout), closed out the open dataset-licensing question, and finalized the outreach materials this project was always meant to produce.

## Honest Limitations (Documented, Not Hidden)

This project tries to state plainly what it does not do, rather than let a polished demo imply more than it proves:

- **Not a clinical device**, and not validated against real patient populations or real clinical deployments.
- **Metrics are lab-scale.** Evaluation numbers come from small public and synthetic datasets; confidence intervals are wide, and this is stated wherever a metric is shown.
- **Known, accepted detection gaps** (jittered freeze replay, slow visibility collapse, sufficiently slow break-glass abuse) are documented in the threat model rather than silently tuned away.
- **Key custody is simulated.** The signing key used throughout is a committed, clearly labeled development key, chosen deliberately for reproducibility. Production key custody (a TPM, HSM, or KMS) is out of scope for a lab project, and every document says so.
- **Deliberately out of scope:** full key-rotation with revocation windows, crypto-shredding and envelope encryption (this system is integrity-protected, not confidentiality-protected — the two are different problems), and real-footage calibration of the sensor-plane rules.
- **No raw video, frames, or redistributable clips** from any public dataset are included anywhere in this repo — only derived metrics, pose-coordinate fixtures, and code.

## Tech Stack

- **Pipeline:** Python, MediaPipe (Tasks API), pandas, scikit-learn-adjacent rule logic, MLflow (local file store)
- **Security:** `pySigma`, Python `cryptography` (ECDSA P-256, RFC 6979 deterministic signing), `bandit`, `pip-audit`
- **Web demo:** vanilla HTML/CSS/JavaScript, Web Crypto API (`crypto.subtle`) for client-side signature and hash-chain verification — no frameworks, no runtime dependencies, no external network calls
- **Testing:** `pytest`, Node's built-in test runner and `assert` module for the web-side logic
- **CI:** GitHub Actions — tests, security scanning, and a drift check confirming the committed, built demo always matches a fresh build from source

## Running Locally

```bash
git clone https://github.com/T0MM4S/Clinical-EGPL.git
cd Clinical-EGPL
pip install -r requirements.txt -r requirements-dev.txt

# run the full pipeline test suite
pytest -v

# rebuild the web demo from the real checkpoint data
python scripts/build_web_demo.py --checkpoints checkpoints --out web/index.html
# (or just `python scripts/build_web_demo.py` — the defaults already point here)

# serve it locally — the Web Crypto API requires a secure context,
# so opening the file directly (file://) will not work for the verifier
python -m http.server 8000 -d web
# then open http://localhost:8000
```

## Repo Structure

```
src/            extract, classify, evaluate, audit, detect, investigate, report, signing, manifest, anchor
detection-rules/  Sigma YAML rules, one per detection
docs/           THREAT_MODEL.md, rule_catalog.yml, and a PHASE2–PHASE5 decision ledger per phase
scenarios/      fixture data for all seven scenarios
checkpoints/    exported per-stage JSON per scenario, consumed by the web demo
web/            the self-contained static demo and its build script
tests/          pytest and Node test suites, mirroring src/ and web/
scripts/        build_web_demo.py, scan_forbidden.sh, manifest and parity tooling
keys/dev/       the INSECURE dev keypair, and why it's committed and public
models/         the pinned pose_landmarker_lite.task model and its own README
.github/        the security CI workflow (tests, bandit, pip-audit, drift check)
```

## Status

All six phases complete and independently reviewed. Phases 2 through 5's design decisions, spec amendments, and audit findings are recorded in `docs/PHASE2.md` through `docs/PHASE5.md`; Phase 1 and Phase 6 are described above.

---

Questions, or interested in the engineering behind it — reach out via the links on the [live demo](https://clinical-egpl.vercel.app).
