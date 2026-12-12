"""The browser code (web/chain.js) must give the same verdict as Python, field for field:

* Phase 3: the hash chain (verify_audit_chain).
* Phase 4: ECDSA P-256 signatures over the raw 64-byte r||s, seq, and the signed checkpoint
  (verify_chain_checkpoint). Cases are added here BEFORE the JS and the Python emitters change.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.anchor import CHECKPOINT_NAME, verify_chain_checkpoint, write_chain_checkpoint  # noqa: E402
from src.audit import GENESIS_HASH, _build_record, _record_hash, generate_synthetic_access_log, verify_audit_chain  # noqa: E402
from src.signing import get_dev_signer, p1363_to_der  # noqa: E402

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


def _rechain(lines, **seq_fix):
    """Rewrite every hash (and optionally re-number seq) so the chain looks perfect. Signatures stay as they were."""
    prev, out = GENESIS_HASH, []
    for i, line in enumerate(lines):
        rec = json.loads(line)
        if seq_fix.get("renumber"):
            rec["seq"] = i + 1
        rec["prev_hash"] = prev
        rec["record_hash"] = prev = _record_hash(rec, prev)
        out.append(json.dumps(rec))
    return out


def _sig(lines, i, fn):
    rec = json.loads(lines[i])
    rec["signature"] = fn(rec["signature"])
    return lines[:i] + [json.dumps(rec)] + lines[i + 1:]


def _tamper_log(tmp_path):
    p = tmp_path / "t.jsonl"
    generate_synthetic_access_log(p, 60, seed=5, breach_mode="audit_tamper")
    return _lines(p)


def _cases(tmp_path):
    base = _clean(tmp_path, 25)
    swapped = list(base)
    swapped[4], swapped[5] = swapped[5], swapped[4]
    forged = _edit(base, 6, actor_id="u-forged")
    return {
        "clean": base,
        "field_edited": forged,
        "audit_tamper_scenario_log": _tamper_log(tmp_path),
        "interior_deleted": base[:5] + base[6:],
        "first_deleted": base[1:],
        "tail_truncated": base[:-5],
        "swapped": swapped,
        "missing_record_hash": _drop_key(base, 3, "record_hash"),
        "null_prev_hash": _edit(base, 0, prev_hash=None),
        "empty": [],
        "weird_chars": _weird(tmp_path),
        "int_fields": _int_records([1, 2, 3]),
        "int_extremes": _int_records([0, -5, 2**53 - 1]),
        # Phase 4: signatures and seq
        "recomputed_chain": _rechain(forged),
        "recomputed_chain_and_seq_gap": _rechain(base[:8] + base[9:], renumber=True),
        "seq_gap_rechained_without_renumbering": _rechain(base[:8] + base[9:]),
        "signature_missing": _drop_key(base, 5, "signature"),
        "signature_null": _edit(base, 5, signature=None),
        "signature_uppercase": _sig(base, 5, str.upper),
        "signature_too_short": _sig(base, 5, lambda s: s[:-2]),
        "signature_non_hex": _sig(base, 5, lambda s: "zz" + s[2:]),
        "signature_all_zero": _sig(base, 5, lambda s: "00" * 64),
        "signature_flipped_bit": _sig(base, 5, lambda s: s[:-1] + ("0" if s[-1] != "0" else "1")),
        "signature_der_encoded": _sig(base, 5, lambda s: p1363_to_der(bytes.fromhex(s)).hex()),
        "signature_swapped_between_records": _edit(base, 5, signature=json.loads(base[6])["signature"]),
        "wrong_key_id_rehashed": _rechain(_edit(base, 3, key_id="attacker-key")),
        "null_key_id_rehashed": _rechain(_edit(base, 3, key_id=None)),
        "seq_as_string": _rechain(_edit(base, 4, seq="5")),
        "seq_true": _rechain(_edit(base, 4, seq=True)),
        "seq_beyond_safe_range": _rechain(_edit(base, 4, seq=2**60)),
        "seq_duplicate": _rechain(_edit(base, 4, seq=4)),
        "seq_missing": _rechain([json.dumps({k: v for k, v in json.loads(base[2]).items() if k != "seq"})] + base[3:]),
        "extra_string_field": _edit(base, 2, note="x"),
        "nested_field": _edit(base, 2, note={"a": 1}),
    }





def _run(args, stdin=None):
    proc = subprocess.run(["node", str(CLI), *map(str, args)], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


CHAIN_KEYS = {"valid": "valid", "verifiedCount": "verified_count", "brokenAtEventId": "broken_at_event_id",
              "seqOk": "seq_ok", "signaturesValid": "signatures_valid", "firstBadSeq": "first_bad_seq",
              "firstBadSignatureEventId": "first_bad_signature_event_id"}
ANCHOR_KEYS = {"anchored": "anchored", "reason": "reason", "reasons": "reasons",
               "expectedLastSeq": "expected_last_seq", "actualLastSeq": "actual_last_seq",
               "missingHeartbeatSeqs": "missing_heartbeat_seqs", "recordsAfterCheckpoint": "records_after_checkpoint"}


def _names():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        return list(_cases(Path(d)))


@pytest.mark.parametrize("name", _names())
def test_js_verdict_equals_python_verdict_field_for_field(tmp_path, name):
    path = tmp_path / f"{name}.jsonl"
    _write(path, _cases(tmp_path)[name])
    py = verify_audit_chain(str(path))
    raw = _run([path])["chain"]
    assert {py_key: raw[js_key] for js_key, py_key in CHAIN_KEYS.items()} == {k: py[k] for k in CHAIN_KEYS.values()}


def test_the_clean_generated_log_is_valid_in_both_and_the_known_bad_ones_are_not(tmp_path):
    """Guard against a parity test that passes because both sides say 'invalid' for everything."""
    cases = _cases(tmp_path)
    verdicts = {}
    for name in ("clean", "tail_truncated", "weird_chars"):
        path = tmp_path / f"{name}.jsonl"
        _write(path, cases[name])
        verdicts[name] = (verify_audit_chain(str(path))["valid"], _run([path])["chain"]["valid"])
    assert verdicts == {"clean": (True, True), "tail_truncated": (True, True), "weird_chars": (True, True)}
    for name in ("field_edited", "recomputed_chain", "signature_der_encoded", "wrong_key_id_rehashed", "seq_as_string",
                 "interior_deleted", "seq_beyond_safe_range"):
        path = tmp_path / f"{name}.jsonl"
        _write(path, cases[name])
        assert verify_audit_chain(str(path))["valid"] is False and _run([path])["chain"]["valid"] is False, name


def test_the_recomputed_chain_shows_the_phase_4_proof_identically_in_both(tmp_path):
    path = tmp_path / "r.jsonl"
    _write(path, _cases(tmp_path)["recomputed_chain"])
    py = verify_audit_chain(str(path))
    js = _run([path])["chain"]
    assert py["verified_count"] == js["verifiedCount"] == 25 and py["broken_at_event_id"] is None
    assert py["signatures_valid"] is False and js["signaturesValid"] is False
    assert py["first_bad_signature_event_id"] == js["firstBadSignatureEventId"] is not None


# ---- checkpoint parity ------------------------------------------------------------------------------------

def _anchored_log(tmp_path, n=60):
    log = tmp_path / "a.jsonl"
    generate_synthetic_access_log(log, n, seed=9)
    cp = write_chain_checkpoint(str(log), str(tmp_path))
    return _lines(log), tmp_path / CHECKPOINT_NAME, cp


def _cp_cases(tmp_path):
    lines, cp_path, cp = _anchored_log(tmp_path)
    good = json.dumps(cp)
    other = json.loads(lines[4])
    swapped_hash = lines[:10] + [json.dumps({**json.loads(lines[10]), "record_hash": "ab" * 32})] + lines[11:]
    return {
        "anchored": (lines, good),
        "tail_truncated_8": (lines[:-8], good),
        "interior_deleted": (lines[:20] + lines[21:], good),
        "merkle_mismatch_same_length": (swapped_hash, good),
        "log_grew_after_checkpoint": (lines + [json.dumps({**other, "seq": 61})], good),
        "empty_log": ([], good),
        "missing_checkpoint": (lines, None),
        "checkpoint_signature_zero": (lines, json.dumps({**cp, "signature": "00" * 64})),
        "checkpoint_wrong_key_id": (lines, json.dumps({**cp, "key_id": "attacker-key"})),
        "checkpoint_forged_root": (lines, json.dumps({**cp, "merkle_root": "cd" * 32})),
        "checkpoint_forged_for_truncated_log": (lines[:-8], json.dumps(
            {**cp, "n_records": 52, "last_seq": 52, "last_record_hash": json.loads(lines[51])["record_hash"]})),
        "checkpoint_missing_field": (lines, json.dumps({k: v for k, v in cp.items() if k != "timestamp"})),
        "checkpoint_float_count": (lines, json.dumps({**cp, "n_records": 60.5})),
        "checkpoint_bad_signature_format": (lines, json.dumps({**cp, "signature": cp["signature"].upper()})),
        "checkpoint_not_an_object": (lines, "[]"),
        "heartbeat_deleted_and_rechained": (_rechain([l for l in lines if json.loads(l)["seq"] != 30]), good),
    }


@pytest.mark.parametrize("name", list(_cp_cases(Path(__import__("tempfile").mkdtemp()))))
def test_js_checkpoint_verdict_equals_python_verdict(tmp_path, name):
    log_lines, cp_text = _cp_cases(tmp_path)[name]
    log = tmp_path / "log.jsonl"
    _write(log, log_lines)
    cp_path = tmp_path / "cp-under-test.json"
    args = [log]
    if cp_text is not None:
        cp_path.write_text(cp_text)
        args.append(cp_path)
    py = verify_chain_checkpoint(str(log), str(cp_path))
    raw = _run(args)["anchor"]
    assert {py_key: raw[js_key] for js_key, py_key in ANCHOR_KEYS.items()} == {k: py[k] for k in ANCHOR_KEYS.values()}


def test_checkpoint_parity_covers_both_outcomes_and_the_truncation_reasons(tmp_path):
    cases = _cp_cases(tmp_path)
    outcomes = {}
    for name in ("anchored", "tail_truncated_8", "missing_checkpoint", "log_grew_after_checkpoint"):
        log_lines, cp_text = cases[name]
        log = tmp_path / f"{name}.jsonl"
        _write(log, log_lines)
        args = [log]
        if cp_text is not None:
            (tmp_path / f"{name}.cp.json").write_text(cp_text)
            args.append(tmp_path / f"{name}.cp.json")
        outcomes[name] = _run(args)["anchor"]
    assert outcomes["anchored"]["anchored"] is True and outcomes["log_grew_after_checkpoint"]["anchored"] is True
    assert set(outcomes["tail_truncated_8"]["reasons"]) == {"tail_truncated", "seq_gap", "merkle_mismatch"}
    assert outcomes["tail_truncated_8"]["missingHeartbeatSeqs"] == [60]
    assert outcomes["missing_checkpoint"]["reason"] == "missing_checkpoint"


def test_the_signature_is_the_raw_64_byte_form_the_browser_verifies(tmp_path):
    """Python DER vs WebCrypto raw: the committed signatures must be the raw form and verify in both."""
    cases = _cases(tmp_path)
    rec = json.loads(cases["clean"][3])
    assert len(rec["signature"]) == 128
    assert get_dev_signer().verify(rec["record_hash"].encode("utf-8"), bytes.fromhex(rec["signature"]))
    assert _run([_write_and_return(tmp_path / "one.jsonl", cases["clean"])])["chain"]["signaturesValid"] is True


def _write_and_return(path, lines):
    _write(path, lines)
    return path
