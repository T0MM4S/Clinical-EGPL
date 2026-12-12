"""Phase 4 Task 1: signed records, sequence numbers and heartbeats in src/audit.py."""
import json

import pytest

from src.audit import (HEARTBEAT_ACTOR, HEARTBEAT_EVERY, HEARTBEAT_RESOURCE, _record_hash,
                       generate_synthetic_access_log, log_access_event, verify_audit_chain)
from src.signing import get_dev_signer, message_for_hash


def recs(path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()]


def rewrite(path, rs):
    path.write_text("".join(json.dumps(r) + "\n" for r in rs), encoding="utf-8")


def clean(tmp_path, n=40, mode="none"):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), n, 5, breach_mode=mode)
    return p


def test_a_clean_log_verifies_with_every_signature(tmp_path):
    out = verify_audit_chain(str(clean(tmp_path)))
    assert out == {"valid": True, "verified_count": 40, "broken_at_event_id": None, "seq_ok": True,
                   "signatures_valid": True, "first_bad_seq": None, "first_bad_signature_event_id": None}


def test_every_signature_is_over_the_hex_string_of_its_record_hash(tmp_path):
    signer = get_dev_signer()
    for r in recs(clean(tmp_path)):
        assert len(r["signature"]) == 128 and r["signature"] == r["signature"].lower()
        assert signer.verify(message_for_hash(r["record_hash"]), bytes.fromhex(r["signature"]))
        assert not signer.verify(bytes.fromhex(r["record_hash"]), bytes.fromhex(r["signature"]))


def test_the_signature_field_is_not_part_of_the_hash(tmp_path):
    r = recs(clean(tmp_path))[3]
    assert _record_hash(r, r["prev_hash"]) == r["record_hash"]
    assert _record_hash({**r, "signature": "00" * 64}, r["prev_hash"]) == r["record_hash"]
    assert _record_hash({**r, "key_id": "other"}, r["prev_hash"]) != r["record_hash"]   # key_id IS hashed
    assert _record_hash({**r, "seq": 99}, r["prev_hash"]) != r["record_hash"]           # so is seq


def test_b_a_tampered_record_fails_hash_and_signature_and_is_named(tmp_path):
    p = clean(tmp_path, 60, "audit_tamper")
    out = verify_audit_chain(str(p))
    victim = recs(p)[30]
    assert victim["actor_id"] == "u-forged-00"
    assert out["valid"] is False and out["verified_count"] == 30
    assert out["broken_at_event_id"] == victim["event_id"]
    assert out["signatures_valid"] is False and out["first_bad_signature_event_id"] == victim["event_id"]
    assert out["seq_ok"] is True


def test_c_a_fully_recomputed_chain_still_fails_because_the_attacker_cannot_sign(tmp_path):
    p = clean(tmp_path)
    rs = recs(p)
    rs[5]["actor_id"] = "u-forged-00"
    prev = "0" * 64
    for r in rs:
        r["prev_hash"] = prev
        r["record_hash"] = prev = _record_hash(r, r["prev_hash"])
    rewrite(p, rs)
    out = verify_audit_chain(str(p))
    assert out["verified_count"] == 40 and out["broken_at_event_id"] is None
    assert out["signatures_valid"] is False and out["valid"] is False
    assert out["first_bad_signature_event_id"] == rs[5]["event_id"]


def test_d_an_interior_deletion_is_a_seq_gap_and_the_tail_deletion_is_not(tmp_path):
    p = clean(tmp_path)
    rs = recs(p)
    del rs[24]
    rewrite(p, rs)
    out = verify_audit_chain(str(p))
    assert out["seq_ok"] is False and out["first_bad_seq"] == 25 and out["valid"] is False
    p2 = clean(tmp_path)
    rewrite(p2, recs(p2)[:-5])
    out2 = verify_audit_chain(str(p2))
    assert out2["seq_ok"] is True and out2["valid"] is True and out2["verified_count"] == 35


def test_a_seq_gap_with_a_rebuilt_chain_still_fails_on_signatures(tmp_path):
    p = clean(tmp_path)
    rs = recs(p)
    del rs[10]
    prev = "0" * 64
    for r in rs:
        r["prev_hash"] = prev
        r["record_hash"] = prev = _record_hash(r, r["prev_hash"])
    rewrite(p, rs)
    out = verify_audit_chain(str(p))
    assert out["seq_ok"] is False and out["signatures_valid"] is False and out["valid"] is False


def test_e_heartbeats_every_ten_records_flow_through_the_chain(tmp_path):
    rs = recs(clean(tmp_path, 60))
    beats = [r for r in rs if r["action"] == "heartbeat"]
    assert [r["seq"] for r in beats] == [10, 20, 30, 40, 50, 60]
    assert all(r["seq"] % HEARTBEAT_EVERY == 0 for r in beats)
    assert all(r["actor_id"] == HEARTBEAT_ACTOR == "sys-auditd-01" and r["role"] == "secops_admin"
               and r["resource"] == HEARTBEAT_RESOURCE == "audit-chain" for r in beats)
    assert not any(r["action"] == "heartbeat" for r in rs if r["seq"] % 10)
    assert [r["seq"] for r in rs] == list(range(1, 61))


def test_a_deleted_heartbeat_breaks_seq_like_any_other_record(tmp_path):
    p = clean(tmp_path, 60)
    rs = [r for r in recs(p) if r["seq"] != 30]
    rewrite(p, rs)
    out = verify_audit_chain(str(p))
    assert out["seq_ok"] is False and out["first_bad_seq"] == 30


def test_the_logger_continues_seq_from_the_tail(tmp_path):
    p = clean(tmp_path, 12)
    log_access_event(str(p), "evt-x", "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01",
                     timestamp="2026-01-12T20:00:00Z")
    assert recs(p)[-1]["seq"] == 13 and verify_audit_chain(str(p))["valid"] is True


@pytest.mark.parametrize("edit", [
    lambda r: r.pop("signature"),
    lambda r: r.update(signature=None),
    lambda r: r.update(signature="zz" * 64),
    lambda r: r.update(signature=r["signature"].upper()),
    lambda r: r.update(signature=r["signature"][:-2]),
    lambda r: r.update(signature="00" * 64),
    lambda r: r.update(signature=r["signature"][:-1] + ("0" if r["signature"][-1] != "0" else "1")),
])
def test_missing_or_malformed_signatures_fail_closed(tmp_path, edit):
    p = clean(tmp_path)
    rs = recs(p)
    edit(rs[7])
    rewrite(p, rs)
    out = verify_audit_chain(str(p))
    assert out["valid"] is False and out["signatures_valid"] is False
    assert out["first_bad_signature_event_id"] == rs[7]["event_id"]


def test_a_wrong_or_missing_key_id_fails_closed(tmp_path):
    for change in ({"key_id": "attacker-key"}, {"key_id": None}):
        p = clean(tmp_path)
        rs = recs(p)
        rs[2].update(change)
        prev = "0" * 64
        for r in rs:
            r["prev_hash"] = prev
            r["record_hash"] = prev = _record_hash(r, r["prev_hash"])
        rewrite(p, rs)
        out = verify_audit_chain(str(p))
        assert out["valid"] is False and out["signatures_valid"] is False


@pytest.mark.parametrize("bad", [1.0, 2.5, True, "7", None])
def test_a_non_integer_seq_fails_closed(tmp_path, bad):
    p = clean(tmp_path)
    rs = recs(p)
    rs[4]["seq"] = bad
    rewrite(p, rs)
    out = verify_audit_chain(str(p))
    assert out["valid"] is False and out["seq_ok"] is False


def test_a_float_or_boolean_in_a_hashed_field_fails_closed(tmp_path):
    for bad in (1.5, True):
        p = clean(tmp_path)
        rs = recs(p)
        rs[1]["resource"] = bad
        rewrite(p, rs)
        out = verify_audit_chain(str(p))
        assert out["valid"] is False and out["broken_at_event_id"] == rs[1]["event_id"]


def test_generated_logs_are_byte_for_byte_reproducible_including_signatures(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    generate_synthetic_access_log(str(a), 60, 5)
    generate_synthetic_access_log(str(b), 60, 5)
    assert a.read_bytes() == b.read_bytes()
