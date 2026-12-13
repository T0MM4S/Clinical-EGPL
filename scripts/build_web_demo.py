"""Build web/index.html: the page shell plus every scenario's real checkpoint JSON, embedded inline.

    python scripts/build_web_demo.py [--checkpoints DIR] [--out PATH] [--template PATH]

The data goes into one <script id="bundle-data" type="application/json"> block, so the page needs no
fetch() and no server-side data. This is build-time tooling only; the shipped page is plain HTML/CSS/JS.
"""
import argparse
import base64
import hashlib
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.audit import GENESIS_HASH, MAX_SAFE_INTEGER, _record_hash  # noqa: E402
from src.signing import DEV_KEY_ID, DEV_PUBLIC_KEY_PATH  # noqa: E402
from src.rule_catalog import CATALOG_PATH, load_catalog  # noqa: E402

SCENARIOS = ("clean_catch", "adl_near_miss", "insider_breach", "audit_tamper", "log_truncation", "camera_freeze",
             "kill_chain")
STAGES = ("01_extract", "02_classify", "03_evaluate", "04_audit", "05_detect", "06_report")
MARKER = "<!--BUNDLE_DATA-->"
DEFAULT_TEMPLATE = ROOT / "web" / "template.html"
MINIMAL_TEMPLATE = (
    '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
    "<title>Clinical edge privacy lab</title>\n</head>\n<body>\n<div id=\"app\"></div>\n"
    f"{MARKER}\n</body>\n</html>\n"
)


def _load_stage(checkpoints_dir: Path, scenario: str, stage: str) -> dict:
    path = checkpoints_dir / scenario / f"{stage}.json"
    if not path.is_file():
        raise FileNotFoundError(f"missing checkpoint for scenario {scenario!r}, stage {stage}: {path}")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ValueError(f"malformed checkpoint {scenario}/{stage}: not valid JSON ({exc})") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"malformed checkpoint {scenario}/{stage}: expected a JSON object")
    if doc.get("scenario") != scenario or doc.get("stage") != stage.split("_", 1)[1]:
        raise ValueError(
            f"malformed checkpoint {scenario}/{stage}: says scenario={doc.get('scenario')!r} "
            f"stage={doc.get('stage')!r}"
        )
    return doc


def _signing_block() -> dict:
    """The PUBLIC verify key the page imports into WebCrypto. SPKI base64 is the PEM body, so no crypto library is needed
    here. It is the INSECURE dev key: anyone can read its private half from keys/dev, so a green tick proves the
    plumbing, not who wrote the log."""
    pem = Path(DEV_PUBLIC_KEY_PATH).read_text(encoding="ascii")
    body = "".join(line for line in pem.splitlines() if line and not line.startswith("-----"))
    base64.b64decode(body, validate=True)
    return {
        "key_id": DEV_KEY_ID,
        "algorithm": "ECDSA P-256 with SHA-256",
        "signature_encoding": "raw 64-byte r||s as 128 hex characters",
        "signed_bytes": "UTF-8 bytes of the 64-character hex string of record_hash (checkpoint: of merkle_root)",
        "public_key_spki_base64": body,
        "insecure": True,
    }


def _check_json_numbers(obj, where: str) -> None:
    """Floats and booleans can never be hashed identically in Python and JavaScript; refuse them at build time."""
    if isinstance(obj, bool) or isinstance(obj, float):
        raise ValueError(f"{where}: floats and booleans are not allowed in audit records or checkpoints")
    if isinstance(obj, int) and abs(obj) > MAX_SAFE_INTEGER:
        raise ValueError(f"{where}: integer outside the JavaScript safe range")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _check_json_numbers(v, f"{where}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _check_json_numbers(v, f"{where}[{i}]")


def _load_chain_checkpoint(checkpoints_dir: Path, scenario: str) -> dict:
    path = checkpoints_dir / scenario / "chain_checkpoint.json"
    if not path.is_file():
        raise FileNotFoundError(f"missing chain checkpoint for scenario {scenario!r}: {path}")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ValueError(f"malformed chain checkpoint {scenario}: not valid JSON ({exc})") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"malformed chain checkpoint {scenario}: expected a JSON object")
    _check_json_numbers(doc, f"{scenario}/chain_checkpoint")
    return doc


def _parity_fixture() -> dict:
    """One fixed record (strings and nulls only) hashed by Python; web/chain.js must reproduce the hash."""
    record = {
        "event_id": "parity-0001",
        "timestamp": "2026-01-12T08:00:00Z",
        "actor_id": "u-caf\u00e9-\u4e2d",
        "role": "nurse",
        "assigned_ward": "ICU",
        "room_id": "ICU-01",
        "action": "view_alert",
        "resource": 'alert:"q" back\\slash\nnewline \U0001F600',
        "incident_id": None,
        "prev_hash": GENESIS_HASH,
    }
    return {"record": record, "record_hash": _record_hash(record, record["prev_hash"])}


_JS_TYPES = ("", "text/javascript", "application/javascript", "module")


class _InlineBlocks(HTMLParser):
    """Collect the exact text of every inline <script> (no src) and <style> block."""

    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.scripts, self.styles = [], []
        self._open = None            # ("script"|"style", is_wanted, [text pieces])

    def handle_starttag(self, tag, attrs):
        if tag not in ("script", "style"):
            return
        a = {k: (v if v is not None else "") for k, v in attrs}
        if tag == "script":
            wanted = "src" not in a and a.get("type", "").strip().lower() in _JS_TYPES
        else:
            wanted = True
        self._open = (tag, wanted, [])

    def handle_data(self, data):
        if self._open:
            self._open[2].append(data)

    def handle_endtag(self, tag):
        if self._open and self._open[0] == tag:
            kind, wanted, pieces = self._open
            self._open = None
            if wanted:
                (self.scripts if kind == "script" else self.styles).append("".join(pieces))


def _csp_hash(text: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")


def compute_csp_hashes(html_source: str) -> dict:
    """CSP hashes for every inline executable <script> and every inline <style> block of a page.

    Returns {"script-src": [...], "style-src": [...]} of `sha256-<base64>` values over the exact text between
    the tags (CSP hashes the bytes unchanged: no trimming). Scripts loaded by `src`, and non-executable data
    blocks such as the bundle-data `application/json` block, are never hashed. Order follows the page.
    """
    parser = _InlineBlocks()
    parser.feed(html_source)
    parser.close()
    return {"script-src": [_csp_hash(t) for t in parser.scripts], "style-src": [_csp_hash(t) for t in parser.styles]}


def csp_policy(hashes: dict) -> str:
    """The Content-Security-Policy string: fixed locked-down directives plus the computed inline hashes.

    'self' stays in script-src and style-src because the page loads style.css and its .js files as separate
    same-origin files; hashes alone would block every one of them. There is no 'unsafe-inline' or 'unsafe-eval'.
    Subresource Integrity is deliberately not used: the files are same-origin and local, so an attacker able to
    change one could change its integrity attribute in the page just as easily; SRI would add nothing.
    """
    def src(kind):
        return " ".join(["'self'"] + [f"'{h}'" for h in hashes[kind]])
    return "; ".join([
        "default-src 'none'", "connect-src 'none'", "base-uri 'none'", "form-action 'none'", "object-src 'none'",
        "img-src 'self' data:", f"style-src {src('style-src')}", f"script-src {src('script-src')}",
    ])


_CHARSET_META = re.compile(r'<meta\s+charset=["\']?utf-8["\']?\s*/?>', re.I)


def _with_csp(page: str) -> str:
    """Insert the CSP <meta> directly after the charset meta, before any script or stylesheet link."""
    tag = f'<meta http-equiv="Content-Security-Policy" content="{csp_policy(compute_csp_hashes(page))}">'
    m = _CHARSET_META.search(page)
    if not m:
        raise ValueError("template needs a <meta charset=\"utf-8\"> so the CSP meta can follow it")
    return page[:m.end()] + "\n" + tag + page[m.end():]


def _embed(obj) -> str:
    """JSON that is safe inside a <script> block: '<' and the JS line separators are escaped."""
    text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def build_bundle(checkpoints_dir, output_path, template_path=None) -> None:
    """Read all six stage checkpoints of all seven scenarios plus the rule catalog; write one HTML file.

    Raises FileNotFoundError (naming the scenario and stage) for a missing checkpoint and ValueError for a
    malformed one. Nothing is written unless every input is valid.
    """
    checkpoints_dir, output_path = Path(checkpoints_dir), Path(output_path)
    scenarios = {s: {st: _load_stage(checkpoints_dir, s, st) for st in STAGES} for s in SCENARIOS}
    for name, stages in scenarios.items():
        _check_json_numbers(stages["04_audit"].get("events", []), f"{name}/04_audit.events")
        stages["chain_checkpoint"] = _load_chain_checkpoint(checkpoints_dir, name)
    bundle = {
        "scenario_order": list(SCENARIOS),
        "scenarios": scenarios,
        "rule_catalog": list(load_catalog(CATALOG_PATH).values()),
        "parity_fixture": _parity_fixture(),
        "signing": _signing_block(),
    }
    tpl_path = Path(template_path) if template_path else (DEFAULT_TEMPLATE if DEFAULT_TEMPLATE.is_file() else None)
    template = tpl_path.read_text(encoding="utf-8") if tpl_path else MINIMAL_TEMPLATE
    if template.count(MARKER) != 1:
        raise ValueError(f"template must contain exactly one {MARKER} marker")
    block = f'<script id="bundle-data" type="application/json">{_embed(bundle)}</script>'
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(_with_csp(template.replace(MARKER, block)), encoding="utf-8", newline="\n")


def main(argv=None) -> None:
    p = argparse.ArgumentParser(description="Bundle real checkpoint data into the static demo page.")
    p.add_argument("--checkpoints", default=str(ROOT / "checkpoints"))
    p.add_argument("--out", default=str(ROOT / "web" / "index.html"))
    p.add_argument("--template", default=None)
    a = p.parse_args(argv)
    build_bundle(a.checkpoints, a.out, a.template)
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
