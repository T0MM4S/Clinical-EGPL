"""Build web/index.html: the page shell plus every scenario's real checkpoint JSON, embedded inline.

    python scripts/build_web_demo.py [--checkpoints DIR] [--out PATH] [--template PATH]

The data goes into one <script id="bundle-data" type="application/json"> block, so the page needs no
fetch() and no server-side data. This is build-time tooling only; the shipped page is plain HTML/CSS/JS.
"""
import argparse
import base64
import json
import sys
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
    output_path.write_text(template.replace(MARKER, block), encoding="utf-8")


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
