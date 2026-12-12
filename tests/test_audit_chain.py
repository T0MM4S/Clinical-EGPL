"""Phase 2 Task 3: SHA-256 hash chain over the access log."""
import hashlib
import json

import pytest

from src.audit import (GENESIS_HASH, KEYS, generate_synthetic_access_log, log_access_event,
                       verify_audit_chain)

T = "2026-01-12T09:00:00Z"


def core(out):
    """The three Phase 2 keys of verify_audit_chain's result (Phase 4 added four more)."""
    return {k: out[k] for k in ("valid", "verified_count", "broken_at_event_id")}


def canonical_hash(record, prev_hash):
    payload = {k: v for k, v in record.items() if k not in ("prev_hash", "record_hash", "signature")}
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256((prev_hash + text).encode("utf-8")).hexdigest()


def write_log(path, n=4):
    for i in range(n):
        log_access_event(str(path), f"evt-{i}", "u-1", "nurse", "ICU", "ICU-01", "view_pose",
                         "pose:ICU-01", timestamp=f"2026-01-12T09:00:0{i}Z")


def lines(path):
    return path.read_text().splitlines()


def rewrite(path, recs):
    path.write_text("".join(json.dumps(r) + "\n" for r in recs))


def recs(path):
    return [json.loads(l) for l in lines(path)]


def test_schema_ends_with_key_id_prev_hash_record_hash_signature():
    assert KEYS[-4:] == ("key_id", "prev_hash", "record_hash", "signature")
    assert "seq" in KEYS and KEYS.index("incident_id") < KEYS.index("key_id")
    assert GENESIS_HASH == "0" * 64


def test_first_record_chains_to_genesis_and_hash_matches_spec(tmp_path):
    p = tmp_path / "a.jsonl"
    log_access_event(str(p), "evt-1", "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01", timestamp=T)
    rec = recs(p)[0]
    assert list(rec) == list(KEYS)
    assert rec["incident_id"] is None                       # key always present
    assert rec["prev_hash"] == "0" * 64
    assert rec["record_hash"] == canonical_hash(rec, "0" * 64)


def test_each_record_points_at_the_previous_record_hash(tmp_path):
    p = tmp_path / "a.jsonl"
    write_log(p)
    rs = recs(p)
    for prev, cur in zip(rs, rs[1:]):
        assert cur["prev_hash"] == prev["record_hash"]
        assert cur["record_hash"] == canonical_hash(cur, cur["prev_hash"])


def test_incident_id_is_part_of_the_hash(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    args = ("evt-1", "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01")
    log_access_event(str(a), *args, timestamp=T)
    log_access_event(str(b), *args, timestamp=T, incident_id="INC-7")
    ra, rb = recs(a)[0], recs(b)[0]
    assert rb["incident_id"] == "INC-7" and ra["record_hash"] != rb["record_hash"]
    assert verify_audit_chain(str(b))["valid"] is True


def test_cannot_extend_a_legacy_unchained_log(tmp_path):
    p = tmp_path / "a.jsonl"
    legacy = {k: None for k in KEYS if k != "record_hash"}
    legacy.update(event_id="old", timestamp=T)
    p.write_text(json.dumps(legacy) + "\n")
    with pytest.raises(ValueError, match="chain"):
        log_access_event(str(p), "evt-1", "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01", timestamp=T)
    assert len(lines(p)) == 1


def test_generator_and_logger_share_one_record_builder(tmp_path):
    gen, replay = tmp_path / "g.jsonl", tmp_path / "r.jsonl"
    generate_synthetic_access_log(str(gen), 25, 7)
    for r in recs(gen):
        log_access_event(str(replay), r["event_id"], r["actor_id"], r["role"], r["assigned_ward"],
                         r["room_id"], r["action"], r["resource"], timestamp=r["timestamp"])
    assert gen.read_bytes() == replay.read_bytes()


@pytest.mark.parametrize("mode", ["none", "insider"])
def test_generated_logs_always_verify(tmp_path, mode):
    p = tmp_path / "g.jsonl"
    generate_synthetic_access_log(str(p), 200, 42, breach_mode=mode)
    assert core(verify_audit_chain(str(p))) == {"valid": True, "verified_count": 200, "broken_at_event_id": None}


def test_empty_file_is_valid(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text("")
    assert verify_audit_chain(str(p)) == {
        "valid": True, "verified_count": 0, "broken_at_event_id": None, "seq_ok": True, "signatures_valid": True,
        "first_bad_seq": None, "first_bad_signature_event_id": None}


def test_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        verify_audit_chain(str(tmp_path / "nope.jsonl"))


def test_editing_a_field_is_detected_at_that_record(tmp_path):
    p = tmp_path / "a.jsonl"
    write_log(p)
    rs = recs(p)
    rs[2]["actor_id"] = "u-someone-else"
    rewrite(p, rs)
    assert core(verify_audit_chain(str(p))) == {"valid": False, "verified_count": 2, "broken_at_event_id": "evt-2"}


def test_deleting_an_interior_line_is_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    write_log(p)
    rs = recs(p)
    del rs[1]
    rewrite(p, rs)
    out = verify_audit_chain(str(p))
    assert core(out) == {"valid": False, "verified_count": 1, "broken_at_event_id": "evt-2"}
    assert out["seq_ok"] is False and out["first_bad_seq"] == 2     # seq 1, 3, 4: the gap is at position 2


def test_deleting_the_first_line_is_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    write_log(p)
    rs = recs(p)[1:]
    rewrite(p, rs)
    assert verify_audit_chain(str(p))["valid"] is False
    assert verify_audit_chain(str(p))["broken_at_event_id"] == "evt-1"


def test_reordering_lines_is_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    write_log(p)
    rs = recs(p)
    rs[1], rs[2] = rs[2], rs[1]
    rewrite(p, rs)
    out = verify_audit_chain(str(p))
    assert out["valid"] is False and out["broken_at_event_id"] == "evt-2"


def test_legacy_unchained_record_fails_closed(tmp_path):
    p = tmp_path / "a.jsonl"
    write_log(p, 2)
    rs = recs(p)
    rs[1].pop("record_hash")
    rewrite(p, rs)
    assert core(verify_audit_chain(str(p))) == {"valid": False, "verified_count": 1, "broken_at_event_id": "evt-1"}
    rs = recs(p)
    rs[0]["prev_hash"] = None
    rewrite(p, rs)
    assert verify_audit_chain(str(p))["valid"] is False


def test_malformed_line_raises_with_line_number(tmp_path):
    p = tmp_path / "a.jsonl"
    write_log(p, 2)
    p.write_text(p.read_text() + "{not json\n")
    with pytest.raises(ValueError, match="line 3"):
        verify_audit_chain(str(p))


def test_known_limit_trailing_record_deletion_is_not_detected_by_the_chain_alone(tmp_path):
    """Documented in THREAT_MODEL.md (T7): the surviving records stay contiguous and correctly signed, so
    seq_ok is true too. Only the signed external checkpoint (src/anchor.py) catches this."""
    p = tmp_path / "a.jsonl"
    write_log(p)
    rewrite(p, recs(p)[:-1])
    out = verify_audit_chain(str(p))
    assert out["valid"] is True and out["seq_ok"] is True and out["signatures_valid"] is True


def test_recomputing_the_whole_chain_no_longer_works_because_the_attacker_cannot_sign(tmp_path):
    """THE Phase 4 proof (T8): hashes AND seq are rewritten correctly, the old signatures stay."""
    p = tmp_path / "a.jsonl"
    write_log(p)
    rs = recs(p)
    rs[1]["actor_id"] = "u-forged"
    prev = "0" * 64
    for i, r in enumerate(rs, start=1):
        r["seq"] = i
        r["prev_hash"] = prev
        r["record_hash"] = prev = canonical_hash(r, r["prev_hash"])
    rewrite(p, rs)
    out = verify_audit_chain(str(p))
    assert out["verified_count"] == 4 and out["broken_at_event_id"] is None      # the chain itself looks perfect
    assert out["seq_ok"] is True
    assert out["signatures_valid"] is False
    assert out["first_bad_signature_event_id"] == "evt-1"   # evt-0 is untouched; evt-1 onward carry old signatures
    assert out["valid"] is False
