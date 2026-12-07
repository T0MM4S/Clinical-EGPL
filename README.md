# Clinical-EGPL

A privacy-first lab built on public and synthetic data only. It pairs a pose-only fall detector with a
tamper-evident access log, Sigma detection rules and an incident builder, and ships a static web demo of the whole
pipeline. It is a lab-scale study, not a clinical device, and not an assessment of any company's live systems.

## Pipeline

Six checkpoints per scenario: extract (pose landmarks, no raw video stored), classify, evaluate, audit
(hash-chained access log), detect (Sigma rules), report (incident). Four synthetic scenarios live in `scenarios/`, and
their exported checkpoints in `checkpoints/`.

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
- `docs/THREAT_MODEL.md`
