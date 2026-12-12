# Phase 3 notes: the interactive web demo

`web/index.html` is a generated, committed, self-contained page. It embeds the real checkpoint data of four
synthetic scenarios (six since Phase 4, see `docs/PHASE4.md`) and replays the pipeline stage by stage next to a client-side view of the hash-chained access log.

## Building

```
python scripts/build_web_demo.py --checkpoints checkpoints --out web/index.html
```

The script reads `web/template.html`, validates all 24 checkpoints (four scenarios, six stages each) and fails loudly
on a missing or malformed file. It writes nothing unless every checkpoint is valid. CI rebuilds the page and fails if
`git diff --exit-code web/index.html` shows a difference, so the committed page cannot drift from the data.

## Viewing

Serve the folder and open the printed address:

```
python -m http.server 8000 -d web
```

then browse to `http://localhost:8000`. Opening `web/index.html` directly (`file://`) also loads the page, and the
replay, ledger and rules all work. The one exception is hash re-verification: the browser exposes Web Crypto
(`crypto.subtle`) only in a secure context, and `file://` is not one in every browser. When it is unavailable the page shows "Needs a secure context" with the serve command above, makes no verification claim, and disables the tamper simulator rather than guess. `http://localhost` counts as secure.

## Hash-chain parity between Python and JavaScript

`web/chain.js` recomputes `SHA-256(prev_hash + canonical_json)` in the browser and must agree byte for byte with
`src/audit.py::verify_audit_chain`. Canonical JSON is every field except `prev_hash` and `record_hash`, with keys sorted
by code point, separators `,` and `:`, and non-ASCII characters written as-is.

**Audit records must stay strings, nulls or safe integers.** (Phase 3 allowed strings and nulls only; Phase 4 added safe integers for `seq`, see `docs/PHASE4.md`. Floats and booleans are still refused.) The JavaScript serializer deliberately throws on numbers, booleans,
arrays and objects, because Python and JavaScript format numbers differently (`1.0` against `1`) and a silent
mismatch would make an intact log look tampered with, or the reverse. If a record ever needs a numeric field, add it
to both serializers together with a parity test first.

Parity is tested three ways: a fixed record whose Python hash is embedded in the bundle, `tests/web/test_chain.mjs`,
and `tests/test_web_chain_parity.py`, which runs both verifiers over edited, deleted, reordered, legacy and empty logs.

## Tamper simulator

"Edit the selected record" changes an in-memory copy only. The embedded data, the checkpoints and the files on disk are
never modified. Switching scenario or pressing "Restore real data" discards the copy. The simulator shows tamper
evidence for edits and interior deletions. It is not tamper proof: someone who rewrites every later hash defeats a
chain with no external anchor (Phase 4 adds signatures and a signed checkpoint, see `docs/PHASE4.md`).

## Keyboard and motion

Space plays or pauses, the left and right arrows move to the previous or next stage. With
`prefers-reduced-motion: reduce` the page skips transitions and cascades and jumps straight to the end state.

## Limits

- The skeleton view draws what `01_extract` stores: hip and shoulder means plus visibility. It is a torso segment, not a
  33-point body. The canvas drawing was checked by eye in a browser, not by an automated pixel test.
- Auto-play of one scenario takes about 72 seconds (12 seconds per stage).
- No `fetch`, no external request and no third-party script: `scripts/check_external_refs.mjs` enforces this on the
  page and every local asset it loads.
