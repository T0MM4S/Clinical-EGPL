# Phase 5 notes: correlation, supply-chain manifests, web hardening

Phase 5 (`docs/Phase-5-Correlation-Supply-Chain-Web-Hardening.md`) joins alerts from different planes into one incident,
tests the rules against inputs built to evade them (and records honestly what got through), signs the model and the rule
pack so a swapped file fails closed, and locks the web page down with a Content-Security-Policy. Everything is still
synthetic or public data. Nothing here touches a real clinical system.

## What shipped

- **Planes and correlation.** Every rule in `docs/rule_catalog.yml` has a `plane` (`access`, `sensor` or `integrity`);
  the loader refuses a missing or unknown plane. `src/investigate.py` gains `CORRELATION_WINDOW_SECONDS = 300`,
  `correlate_incidents` and `build_incident_from_group`. `build_incident` is untouched.
- **`kill_chain`, the seventh scenario** (`scenarios/kill_chain/`, seed 16): break-glass abuse, then three camera freezes,
  then an edited log record. Its detect checkpoint carries one correlated incident across all three planes, severity
  `critical`. The web alert panel lists its stages in time order, as text.
- **Evasion testing.** `tests/fixtures/evasion/` has three generators; `tests/test_evasion.py` runs them through the real
  pipeline. Outcomes are pinned only from real runs (below) and written up in `docs/THREAT_MODEL.md` as new entries T14, T15.
- **Signed manifests.** `src/manifest.py`, `scripts/build_manifests.py`, `model_manifest.json`, `rulepack_manifest.json`,
  `trust/key_ids.json`. Verified before the model is read and before any rule is parsed, on the real paths only.
- **SBOM.** CI writes a CycloneDX SBOM of the direct dependency pins and uploads it as a build artifact.
- **CSP.** `scripts/build_web_demo.py` computes hashes for inline executable scripts and styles and writes a locked
  `<meta http-equiv="Content-Security-Policy">`. `web/app.js` no longer assigns data-derived markup anywhere.

## Rulings

Each row is a decision taken without asking, with what it costs if it was wrong. The user pre-approved the first five
(marked *approved*); the amendments A to F in the spec's Amendment Log are corrections the approved spec already carries.

| # | Ruling | Why | Cost if wrong |
| --- | --- | --- | --- |
| R1 | *approved.* Add `kill_chain` as a seventh scenario instead of building the chain only in unit tests | none of the six scenarios has a cross-plane chain, so the feature would have nothing real to show or regress against | one more scenario to keep in sync (tabs, drift tests) |
| R2 | *approved.* Correlated incidents reuse the existing `severity` field, no new field; `critical` only when the chain spans 2 or more planes, otherwise the highest member level | the web panel, report summary and node tests already read `severity` | a consumer cannot tell "critical because cross-plane" from "critical because one critical rule" without reading `chain_stages` |
| R3 | The window stays at 300 s, an inclusive gap (300 merges, 301 splits), transitive, time only (not actor) | spec Design Decisions; sensor and integrity events have no human actor | unrelated alerts of different planes within 300 s of each other merge into one critical incident |
| R4 | The synthetic integrity match is stamped (on a copy, used only for correlation) with the timestamp of the first bad record (`broken_at_event_id`, else `first_bad_signature_event_id`); for an anchor failure, the last record still in the log; if nothing can place it, it is left out of every group | `meta-tamper` has no timestamp and cannot join a chain otherwise. The exported `matches` keep `timestamp: null`, so the six old checkpoints stay byte-identical | a tamper that is discovered long after it happened is placed at the bad record's time, not at detection time |
| R5 | `correlated_incidents` is an additive key written right after `incident`, only when a group spans 2+ planes | six old detect checkpoints must stay identical (checked with `git diff phase-4 -- checkpoints/<s> scenarios/<s>`, and by a pytest that none of them has the key) | consumers must treat the key as optional |
| R6 | `kill_chain` stages are timed from the override that reaches the rule's threshold (the count is read from `break_glass_abuse.yml`), the first freeze 60 s later, the log edit 120 s after the last freeze. Gaps measured: 64 s then 120 s | the break-glass rule fires on the threshold-th event, not on the last override: the first draft keyed on the last override and the gap to the freeze came out at 604 s, so the chain did not form | if the rule's threshold changes the scenario moves with it, and the checkpoints must be regenerated |
| R7 | `kill_chain` ships no checkpoint of its own: the report writes one from the already-edited log (like `audit_tamper`), so the anchor matches and only the chain and signature break | `log_truncation` is the scenario that demonstrates a checkpoint taken before damage | the scenario does not demonstrate anchoring |
| R8 | Manifests are python-only. The model manifest signs only the SHA-256 (as `message_for_hash`, the UTF-8 of the hex string); `model_path`, `key_id` and `timestamp` sit outside the signature. The rule pack manifest is **hash-then-sign**: SHA-256 of the canonical JSON of the sorted `{filename, sha256}` list, then signed as a hex string. *approved* | same signed-bytes convention as Phase 4's records; reuses `_canonical_json`; one signature covers the whole file list, so an added, removed or changed rule file all fail | a future verifier written in another language must reproduce the canonical JSON exactly |
| R9 | The manifest `timestamp` is the fixed synthetic value `2026-01-01T00:00:00Z`, never the clock | a rebuild is byte-identical, so a drift test can compare the committed manifests to a fresh build | the field reads like a signing time and is not one; documented as such |
| R10 | Manifest checks run only on the real paths: the default model, and the repo's `detection-rules/` (or when a `manifest_path` is passed). Synthetic `pose.csv` runs, injected detectors and test rule directories need no manifest. The manifest's `sha256` must also equal `MODEL_SHA256`; two pins that disagree fail closed | the suite must keep running on fixtures; the real loading paths must not be skippable | a custom model path or rule directory is unchecked unless the caller names a manifest |
| R11 | AML.T0010 (ML Supply Chain Compromise) is carried only in `docs/THREAT_MODEL.md` row T13, as a best-fit analogy; the rule catalog is untouched. *approved* | the catalog is rule-shaped (title, level, ATT&CK id, action) and has no rule for a swapped file; adding a fake rule would weaken its validation | the ATLAS mapping is not machine-checked |
| R12 | SBOM: **go**. `cyclonedx-bom==9.0.2` in `requirements-dev.txt`; a CI step runs `cyclonedx-py requirements requirements.txt --of JSON` and uploads `sbom.json`; `sbom.json` is git-ignored. Measured in a throwaway venv outside the repo: install about 3 s, generation about 2 s, no dependency conflicts | cheap, no new network service, no tracked binaries | requirements mode lists only the 9 direct pins, not transitive packages |
| R13 | The `plane` field is required on every catalog rule and validated (`access`, `sensor`, `integrity`) | a rule with no plane would silently fall out of every escalation | one more field to write when a rule is added |
| R14 | Evasion outcomes were observed first and pinned afterwards (raw runs are in the appendix below); the first pin for the jitter test came from a probe fixture that differed from the test fixture (21 vs 20 identical frames) and failed, so it was re-observed on the real test fixture and re-pinned | spec Design Decision 3: no outcome is stated before a run | none; the failed pin is the process working |
| R15 | Evasion result, jittered replay: **evades.** 3 frozen episodes of 20 frames: longest identical run 20 before, 1 after ±2 px-equivalents (seeds 7, 8, 9), 0 episodes, no rule fired. Jitter sweep: 0.03 px-equivalents still caught, 0.04 evades (longest run 3) | the rule compares coordinates for exact equality at 4 decimals | accepted residual gap, already stated in T12 |
| R16 | Evasion result, sub-threshold visibility drops: **evades.** 30% and 50% of 200 frames at visibility 0 in bursts of at most 9 (longest observed 9, 13 and 22 bursts): 0 collapse episodes, no rule fired. A burst of 11 zero frames also evades; 12 is caught (one 10-frame episode), because the 5-frame mean lags. Two 12-frame bursts fire the blinding rule | the true ceiling is 11, two above the generator's default `max_burst` of 9 | the fixture's default understates the evasion; recorded as T14, accepted |
| R17 | Evasion result, near-miss break-glass (threshold 5 per 1 h, read from the rule): 4 events at 300 s and at 60 s: not caught. 5 events at 300 s and 5 at 900 s (exactly 3600 s): **caught** (the hour is inclusive). 5 at 901 s, 8 at 1201 s and 20 at 1201 s: **not caught** | a count-per-hour rule cannot see a patient attacker | recorded as T15, accepted; no threshold was changed, because tuning to the fixtures would hide the gap |
| R18 | The bursts in `generate_sub_threshold_drops` are kept at least 5 frames apart | two bursts closer than the 5-frame window merge into one long collapse, which is a different test | the generator cannot place more than about 64% of frames |
| R19 | CSP: `'self'` stays in `script-src` and `style-src`; only inline executable scripts and inline styles are hashed (today there are none, so both hash lists are empty); the `bundle-data` JSON block is not hashed; no `unsafe-inline` or `unsafe-eval`. Hashes are computed with `html.parser` over the exact text between tags. A template with no `<meta charset>` is refused | the page loads `style.css` and five `.js` files as separate same-origin files, and hashes alone would block them all | a future inline block must be rebuilt, not hand-edited |
| R20 | Sink audit: the caption (data-derived markup) and the record detail panel were rebuilt with element creation and `textContent`; the three static placeholder strings became `textContent` too. The play/pause icon keeps its single `<path>` from the template and only its `d` attribute changes, instead of `createElementNS` | `createElementNS` needs the SVG namespace URL, and `check_external_refs` rightly flags any `http://` string in a shipped asset | none. The pre-change `app.js` had 3 unsafe assignments, and the new static test fails on it |
| R21 | `esc()` in `web/app.js` was deleted once nothing used it | nothing builds markup from data any more | none |
| R22 | The existing `test_custom_template_gets_the_block_at_its_marker` now includes a `<meta charset>` in its throwaway template | the CSP tag has to follow the charset meta | none |
| R23 | Trusted Types: **no-go.** `require-trusted-types-for` was not added | the audit left no data-derived sink, a static test now bans the sinks, and the directive is Chromium-only. It would add a policy that nothing exercises | a future sink that slips past the static test is not blocked at runtime |
| R24 | `file://` check: **passes.** In real Chromium, over `http.server` and over `file://web/index.html`, all seven scenarios played through all six stages with zero CSP violations and no console errors or warnings; the chain, signature and anchor chips were right (for example `kill_chain`: "Chain broken at record 64 of 64, anchor matches"); the detail panel recomputed hashes; the play/pause icon switched; an in-page tamper broke the chain. Policy was not loosened. As a control, an inline script and an inline `style` attribute added at runtime were both blocked | spec Step 8; this was a scripted browser walk, not an automated test in the suite | the walk is not in CI |
| R25 | The `eval` check in that control was not evidence: `page.evaluate` runs over the DevTools protocol, which is exempt from the page's policy. The absence of `unsafe-eval` is asserted textually only | honesty about what the check proves | `eval` blocking is not observed directly |
| R26 | SRI is skipped, with a comment in `build_web_demo.py` | same-origin local files: anyone who can change a file can change its integrity attribute too | none |
| R27 | The web alert panel adds an optional `incident.correlated` list (id, severity, stages) only when the detect document has `correlated_incidents`; scenarios without a chain get no key at all. The `.incident` panel's `max-height` grew from 560 px to 760 px to fit it | existing panel tests pin the key set | a taller panel on small screens |
| R28 | `tests/web/test_chain.mjs` now treats `kill_chain` like `audit_tamper` (the signature and chain break), with its own numbers: 63 verified records, broken at `evt-kill-chain-cover-up` | the edit is on the last record, not record 30 | none |

## Deferred, and out of scope

- Key rotation with a revocation window, and crypto-shredding: documented as out of scope in `docs/THREAT_MODEL.md`.
- Provenance attestation: not built. The SBOM lists direct pins only.
- Real-footage calibration of the freeze rule: the jitter evasion stays an accepted gap until there is real data.
- The remote `phase-2` branch differs from the local one by hash only; it is yours to force-push if you want them equal.
- Nothing from Phase 5 has been pushed.

## Verifying it yourself

```
python -m pytest -q
node --test tests/web/test_*.mjs
node scripts/check_external_refs.mjs
python scripts/build_web_demo.py && git diff --exit-code web/index.html
python scripts/build_manifests.py && git diff --exit-code model_manifest.json rulepack_manifest.json
for s in clean_catch adl_near_miss insider_breach audit_tamper log_truncation camera_freeze; do
  git diff --exit-code phase-4 -- checkpoints/$s scenarios/$s; done
```

## Appendix: raw outputs of the real runs

Evasion probe runs (Task 2, Step 3), as printed. The first probes used a slightly different base clip than the final tests; the last block is the run on the test fixture whose numbers are pinned.

```
== sanity: exactly frozen baseline (control)
longest identical run 60 fired [] episodes [{'start_frame': 0, 'end_frame': 59, 'n_frames': 60}]
== control: three frozen episodes
control 3 episodes fired: ['Repeated Camera Freeze Suggests Replayed Feed'] 3
== 1. jittered replay (jitter 2px/640), seeds 7,8,9, 3 episodes of 20 frames
7 longest identical run 1 episodes 0 fired []
8 longest identical run 1 episodes 0 fired []
9 longest identical run 1 episodes 0 fired []
   jitter sweep (seed 7):
  px 0.0 longest identical run 21 episodes 3
  px 0.01 longest identical run 21 episodes 3
  px 0.02 longest identical run 21 episodes 3
  px 0.05 longest identical run 2 episodes 0
  px 0.1 longest identical run 2 episodes 0
  px 0.2 longest identical run 1 episodes 0
  px 0.5 longest identical run 1 episodes 0
  px 1.0 longest identical run 1 episodes 0
  px 2.0 longest identical run 1 episodes 0
== 2. sub-threshold drops
frac 0.1 seed 5 dropped 20 longest zero burst 9 bursts 3 min window vis 0.0 collapses 0 fired []
frac 0.1 seed 6 dropped 20 longest zero burst 8 bursts 5 min window vis 0.0 collapses 0 fired []
frac 0.3 seed 5 dropped 60 longest zero burst 9 bursts 13 min window vis 0.0 collapses 0 fired []
frac 0.3 seed 6 dropped 60 longest zero burst 9 bursts 13 min window vis 0.0 collapses 0 fired []
frac 0.5 seed 5 dropped 77 longest zero burst 9 bursts 22 min window vis 0.0 collapses 0 fired []
frac 0.5 seed 6 dropped 72 longest zero burst 9 bursts 21 min window vis 0.0 collapses 0 fired []
  control: one long burst of 12
  collapses 1 [{'start_frame': 53, 'end_frame': 62, 'n_frames': 10, 'min_window_visibility': 0.0}]
== 3. near-miss break-glass (threshold (5, 3600) )
count 4 spacing 300 max in any 1h window  fired []
count 4 spacing 60 max in any 1h window  fired []
count 5 spacing 300 max in any 1h window  fired ['Repeated Break-Glass Access By One Account']
count 5 spacing 900 max in any 1h window  fired ['Repeated Break-Glass Access By One Account']
count 5 spacing 901 max in any 1h window  fired []
count 5 spacing 1000 max in any 1h window  fired []
count 8 spacing 1200 max in any 1h window  fired []
count 8 spacing 1201 max in any 1h window  fired []
count 8 spacing 1500 max in any 1h window  fired []
count 20 spacing 1201 max in any 1h window  fired []
burst 8 collapses []
burst 9 collapses []
burst 10 collapses []
burst 11 collapses []
burst 12 collapses [(53, 62, 10)]
two 12-frame bursts: collapses 2 fired ['Repeated Visibility Collapse Suggests Sensor Blinding']
fixture three_frozen_episodes: longest identical run 20 episodes 3
seed 7 longest 1 episodes 0 fired []
seed 8 longest 1 episodes 0 fired []
seed 9 longest 1 episodes 0 fired []
px 0.0 longest 20 episodes 3
px 0.01 longest 20 episodes 3
px 0.02 longest 20 episodes 3
px 0.03 longest 20 episodes 3
px 0.04 longest 3 episodes 0
px 0.05 longest 2 episodes 0
px 0.1 longest 1 episodes 0
px 2.0 longest 1 episodes 0
```

Browser walk under the CSP (Task 4, Step 8). Columns: tab index, caption stage 1 heading, stage 6 heading, chain chip, detail panel, incident card, correlated stages shown.

```
== http: tabs=7
   (0, 'Extract: kee', 'Report', 'Chain, signatures and anchor verified, 62 of 62 records', '16 rows; recomputed=same as the stored hash', 'no incident', 'chain-stages=0')
   (1, 'Extract: kee', 'Report', 'Chain, signatures and anchor verified, 60 of 60 records', '16 rows; recomputed=same as the stored hash', 'no incident', 'chain-stages=0')
   (2, 'Extract: kee', 'Report', 'Chain, signatures and anchor verified, 200 of 200 records', '16 rows; recomputed=same as the stored hash', 'card sev-high', 'chain-stages=0')
   (3, 'Extract: kee', 'Report', 'Chain broken at record 31 of 60, anchor matches', '16 rows; recomputed=same as the stored hash', 'card sev-critical', 'chain-stages=0')
   (4, 'Extract: kee', 'Report', 'Chain intact, anchor broken: the end of the log is missing (checkpoint ends at record 60, log ends at 52, heartbeat 60 missing)', '16 rows; recomputed=same as the stored hash', 'card sev-critical', 'chain-stages=0')
   (5, 'Extract: kee', 'Report', 'Chain, signatures and anchor verified, 63 of 63 records', '16 rows; recomputed=same as the stored hash', 'card sev-high', 'chain-stages=0')
   (6, 'Extract: kee', 'Report', 'Chain broken at record 64 of 64, anchor matches', '16 rows; recomputed=same as the stored hash', 'card sev-critical', 'chain-stages=3')
   icon playing: M5 4h4v12H5zM11 4h4v12h-4z | paused: M6 4l10 6-10 6V4Z
   after tamper chip: Chain broken at record 6 of 62, anchor matches
   CSP violations: [] | console errors/warnings: []
== file: tabs=7
   (0, 'Extract: kee', 'Report', 'Chain, signatures and anchor verified, 62 of 62 records', '16 rows; recomputed=same as the stored hash', 'no incident', 'chain-stages=0')
   (1, 'Extract: kee', 'Report', 'Chain, signatures and anchor verified, 60 of 60 records', '16 rows; recomputed=same as the stored hash', 'no incident', 'chain-stages=0')
   (2, 'Extract: kee', 'Report', 'Chain, signatures and anchor verified, 200 of 200 records', '16 rows; recomputed=same as the stored hash', 'card sev-high', 'chain-stages=0')
   (3, 'Extract: kee', 'Report', 'Chain broken at record 31 of 60, anchor matches', '16 rows; recomputed=same as the stored hash', 'card sev-critical', 'chain-stages=0')
   (4, 'Extract: kee', 'Report', 'Chain intact, anchor broken: the end of the log is missing (checkpoint ends at record 60, log ends at 52, heartbeat 60 missing)', '16 rows; recomputed=same as the stored hash', 'card sev-critical', 'chain-stages=0')
   (5, 'Extract: kee', 'Report', 'Chain, signatures and anchor verified, 63 of 63 records', '16 rows; recomputed=same as the stored hash', 'card sev-high', 'chain-stages=0')
   (6, 'Extract: kee', 'Report', 'Chain broken at record 64 of 64, anchor matches', '16 rows; recomputed=same as the stored hash', 'card sev-critical', 'chain-stages=3')
   icon playing: M5 4h4v12H5zM11 4h4v12h-4z | paused: M6 4l10 6-10 6V4Z
   after tamper chip: Chain broken at record 6 of 62, anchor matches
   CSP violations: [] | console errors/warnings: []
{'ran': False, 'ev': 'eval allowed'} ['script-src-elem', 'style-src-attr']
NOTE eval: page.evaluate runs through CDP, which is exempt from CSP, so the eval check above is not evidence; unsafe-eval absence is asserted textually only.
Trusted Types: not adopted (no data-derived sinks remain; static test bans them; require-trusted-types-for is Chromium-only).
```
