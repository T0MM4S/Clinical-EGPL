"""Phase 3 Task 3: the browser hash-chain code (web/chain.js) must agree with src.audit.verify_audit_chain."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.audit import GENESIS_HASH, _build_record, _record_hash, generate_synthetic_access_log, verify_audit_chain  # noqa: E402

CLI = ROOT / "scripts" / "parity_cli.mjs"
pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not on PATH")


def _lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def _write(path, lines):
    path.write_text("".join(line + "\n" for line in lines))


def _clean(tmp_path, n=12):
    p = tmp_path / "clean.jsonl"
    generate_synthetic_access_log(p, n, seed=7)
    return _lines(p)


def _edit(lines, i, **changes):
    rec = json.loads(lines[i])
    rec.update(changes)
    return lines[:i] + [json.dumps(rec)] + lines[i + 1:]


def _drop_key(lines, i, key):
    rec = json.loads(lines[i])
    del rec[key]
    return lines[:i] + [json.dumps(rec)] + lines[i + 1:]


def _weird(tmp_path):
    prev, out = GENESIS_HASH, []
    for i, val in enumerate(['café 中 "q" back\\slash\nnl \U0001F600 \x01', "plain"]):
        rec = _build_record(prev, f"e-{i}", "2026-01-12T08:00:00Z", "u-1", "nurse", "ICU", "ICU-01",
                            "view_alert", val, seq=i + 1)
        prev = rec["record_hash"]
        out.append(json.dumps(rec))
    return out


def _int_records(seqs):
    """Hand-built records that carry integer `seq` and a `key_id` (the Phase 4 field types)."""
    prev, out = GENESIS_HASH, []
    for i, seq in enumerate(seqs):
        rec = {"event_id": f"e-{i}", "seq": seq, "timestamp": "2026-01-12T08:00:00Z", "actor_id": "u-1",
               "role": "nurse", "assigned_ward": "ICU", "room_id": "ICU-01", "action": "view_alert",
               "resource": "alert:ICU-01-1000", "incident_id": None, "key_id": "k-é-1"}
        rec["prev_hash"] = prev
        rec["record_hash"] = _record_hash(rec, prev)
        prev = rec["record_hash"]
        out.append(json.dumps(rec))
    return out


def _cases(tmp_path):
    base = _clean(tmp_path)
    swapped = list(base)
    swapped[4], swapped[5] = swapped[5], swapped[4]
    return {
        "clean": base,
        "field_edited": _edit(base, 6, actor_id="u-forged"),
        "interior_deleted": base[:5] + base[6:],
        "first_deleted": base[1:],
        "swapped": swapped,
        "missing_record_hash": _drop_key(base, 3, "record_hash"),
        "null_prev_hash": _edit(base, 0, prev_hash=None),
        "empty": [],
        "weird_chars": _weird(tmp_path),
        "int_fields": _int_records([1, 2, 3]),
        "int_extremes": _int_records([0, -5, 2**53 - 1]),
    }


CASE_NAMES = ["clean", "field_edited", "interior_deleted", "first_deleted", "swapped",
              "missing_record_hash", "null_prev_hash", "empty", "weird_chars", "int_fields", "int_extremes"]


@pytest.mark.parametrize("name", CASE_NAMES)
def test_js_verdict_equals_python_verdict(tmp_path, name):
    path = tmp_path / f"{name}.jsonl"
    _write(path, _cases(tmp_path)[name])
    py = verify_audit_chain(str(path))
    proc = subprocess.run(["node", str(CLI), str(path)], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    raw = json.loads(proc.stdout)
    # Until Task 4 the browser checks the hash chain only (no signatures or seq), so compare that part.
    js = {"verified_count": raw["verifiedCount"], "broken_at_event_id": raw["brokenAtEventId"]}
    assert js == {k: py[k] for k in js}
    if name in ("clean", "empty", "weird_chars", "int_fields", "int_extremes"):
        assert py["broken_at_event_id"] is None
    else:
        assert py["broken_at_event_id"] is not None
