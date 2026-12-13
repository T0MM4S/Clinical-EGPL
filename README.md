# Clinical-EGPL

A privacy-first lab built on public and synthetic data only. It pairs a pose-only fall detector with a
tamper-evident access log, Sigma detection rules and an incident builder, and ships a static web demo of the whole
pipeline. It is a lab-scale study, not a clinical device, and not an assessment of any company's live systems.

## Pipeline

Six checkpoints per scenario: extract (pose landmarks, no raw video stored), classify, evaluate, audit
(signed, hash-chained access log), detect (Sigma rules), report (incident). Seven synthetic scenarios live in `scenarios/`, and
their exported checkpoints in `checkpoints/`: `clean_catch`, `adl_near_miss`, `insider_breach`, `audit_tamper`,
`log_truncation`, `camera_freeze` and `kill_chain`.

Detections are tagged with a plane (access, sensor or integrity). Matches that follow one another within 300 seconds
are grouped, and a group that spans two or more planes becomes a **correlated, critical incident** with its stages in
time order. `kill_chain` shows one: emergency-override abuse, then a frozen camera, then an edited log record.

Supply chain: the pose model and the Sigma rule pack each have a manifest (`model_manifest.json`,
`rulepack_manifest.json`) signed with the same dev key and checked before the file is loaded; a swapped file, or a
swapped file with a rewritten hash, fails closed. CI also writes a CycloneDX SBOM of the direct dependency pins.

The web page carries a Content-Security-Policy `<meta>` tag built with each page build: everything is blocked except
the page's own local files, with `'self'` kept for them, hashes for any future inline block, and no `unsafe-inline` or
`unsafe-eval`. The page builds its text with element creation, never `innerHTML` on data.

Signing caveat: audit records and checkpoints are signed with an **INSECURE** dev key whose private half is committed
in `keys/dev/`, so the signatures prove the plumbing works, not who wrote a log.

## Run it

```
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q
bash scripts/scan_forbidden.sh        # needs FORBIDDEN_NAMES set (comma separated)
```

## View the demo

```
python -m http.server 8000 -d web
```

Open `http://localhost:8000`. Rebuild the page after changing checkpoints:

```
python scripts/build_web_demo.py --checkpoints checkpoints --out web/index.html
node --test tests/web/test_*.mjs
```

## Docs

- `docs/PHASE2.md` hardening: model pinning, audit chain, rules, incidents, CI
- `docs/PHASE3.md` the web demo, serving, hash parity
- `docs/PHASE4.md` signed records, the anchor, sensor detections, six scenarios (`kill_chain` is the seventh, added in Phase 5), rulings
- `docs/PHASE5.md` correlation, evasion testing, signed manifests, CSP, rulings
- `keys/dev/INSECURE-DEV-KEYS.md` why the dev key is public
- `docs/THREAT_MODEL.md`
