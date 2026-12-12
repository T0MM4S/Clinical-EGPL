"""Phase 4 Task 2: signed external checkpoint (src/anchor.py)."""
import hashlib
import json

import pytest

from src.anchor import CHECKPOINT_NAME, FIELDS, merkle_root, verify_chain_checkpoint, write_chain_checkpoint
from src.audit import generate_synthetic_access_log, log_access_event, verify_audit_chain
from src.signing import get_dev_signer, message_for_hash


def recs(p):
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()]


def rewrite(p, rs):
    p.write_text("".join(json.dumps(r) + "\n" for r in rs), encoding="utf-8")


@pytest.fixture
def log(tmp_path):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 60, 5)
    return p


@pytest.fixture
def anchored(log, tmp_path):
    out = tmp_path / "cp"
    cp = write_chain_checkpoint(str(log), str(out))
    return log, out / CHECKPOINT_NAME, cp


def h(i):
    return hashlib.sha256(str(i).encode()).hexdigest()


def sha(a, b):
    return hashlib.sha256(bytes.fromhex(a) + bytes.fromhex(b)).hexdigest()


def test_merkle_root_pairs_hashes_and_promotes_an_odd_node():
    assert merkle_root([]) == hashlib.sha256(b"").hexdigest()
    assert merkle_root([h(1)]) == h(1)
    assert merkle_root([h(1), h(2)]) == sha(h(1), h(2))
    assert merkle_root([h(1), h(2), h(3)]) == sha(sha(h(1), h(2)), h(3))              # h(3) promoted
    assert merkle_root([h(i) for i in range(5)]) == sha(sha(sha(h(0), h(1)), sha(h(2), h(3))), h(4))


def test_checkpoint_round_trip_and_fields(anchored):
    log, cp_path, cp = anchored
    assert list(cp) == list(FIELDS) or set(cp) == set(FIELDS)
    rs = recs(log)
    assert cp["n_records"] == 60 and cp["last_seq"] == 60 and cp["last_record_hash"] == rs[-1]["record_hash"]
    assert cp["merkle_root"] == merkle_root([r["record_hash"] for r in rs])
    assert cp["timestamp"] == rs[-1]["timestamp"] and cp["key_id"] == "dev-ec-p256-01"
    assert get_dev_signer().verify(message_for_hash(cp["merkle_root"]), bytes.fromhex(cp["signature"]))
    assert json.loads(cp_path.read_text()) == cp
    out = verify_chain_checkpoint(str(log), str(cp_path))
    assert out == {"anchored": True, "reason": None, "reasons": [], "expected_last_seq": 60,
                   "actual_last_seq": 60, "missing_heartbeat_seqs": [], "records_after_checkpoint": 0}


def test_checkpoint_is_deterministic(log, tmp_path):
    a = write_chain_checkpoint(str(log), str(tmp_path / "a"))
    b = write_chain_checkpoint(str(log), str(tmp_path / "b"))
    assert a == b and (tmp_path / "a" / CHECKPOINT_NAME).read_bytes() == (tmp_path / "b" / CHECKPOINT_NAME).read_bytes()


def test_tail_truncation_is_invisible_to_the_chain_but_caught_by_the_anchor(anchored):
    log, cp_path, _ = anchored
    rewrite(log, recs(log)[:-8])
    chain = verify_audit_chain(str(log))
    assert chain["valid"] is True and chain["seq_ok"] is True and chain["signatures_valid"] is True   # the limit
    out = verify_chain_checkpoint(str(log), str(cp_path))
    assert out["anchored"] is False and out["reason"] == "tail_truncated"
    assert set(out["reasons"]) == {"tail_truncated", "seq_gap", "merkle_mismatch"}
    assert out["expected_last_seq"] == 60 and out["actual_last_seq"] == 52
    assert out["missing_heartbeat_seqs"] == [60]


def test_interior_deletion_is_a_seq_gap_and_a_merkle_mismatch(anchored):
    log, cp_path, _ = anchored
    rs = recs(log)
    del rs[20]
    rewrite(log, rs)
    out = verify_chain_checkpoint(str(log), str(cp_path))
    assert out["anchored"] is False and "seq_gap" in out["reasons"] and "merkle_mismatch" in out["reasons"]


def test_a_rebuilt_log_with_the_same_length_is_a_merkle_mismatch(anchored):
    log, cp_path, _ = anchored
    rs = recs(log)
    rs[10]["record_hash"] = "ab" * 32
    rewrite(log, rs)
    out = verify_chain_checkpoint(str(log), str(cp_path))
    assert out["reason"] == "merkle_mismatch" and out["reasons"] == ["merkle_mismatch"]


def test_editing_the_checkpoint_to_fit_a_truncated_log_fails_the_signature_or_the_root(anchored):
    log, cp_path, cp = anchored
    rs = recs(log)[:-8]
    rewrite(log, rs)
    forged = dict(cp, last_seq=52, n_records=52, last_record_hash=rs[-1]["record_hash"])
    cp_path.write_text(json.dumps(forged))
    out = verify_chain_checkpoint(str(log), str(cp_path))
    assert out["anchored"] is False and out["reason"] == "merkle_mismatch"     # the signed root is of 60 records
    forged["merkle_root"] = merkle_root([r["record_hash"] for r in rs])
    cp_path.write_text(json.dumps(forged))
    assert verify_chain_checkpoint(str(log), str(cp_path))["reason"] == "bad_signature"


@pytest.mark.parametrize("edit", [
    lambda c: c.update(signature="00" * 64),
    lambda c: c.update(key_id="attacker-key"),
    lambda c: c.update(merkle_root="cd" * 32),
])
def test_bad_signature_or_key(anchored, edit):
    log, cp_path, cp = anchored
    edit(cp)
    cp_path.write_text(json.dumps(cp))
    assert verify_chain_checkpoint(str(log), str(cp_path))["reason"] == "bad_signature"


def test_missing_and_malformed_checkpoints_fail_closed(anchored, tmp_path):
    log, cp_path, cp = anchored
    out = verify_chain_checkpoint(str(log), str(tmp_path / "nope.json"))
    assert out["anchored"] is False and out["reason"] == "missing_checkpoint"
    for bad in ("{not json", json.dumps({"last_seq": 1}), json.dumps(dict(cp, n_records=1.5)),
                json.dumps(dict(cp, n_records=True)), json.dumps(dict(cp, signature="zz")), "[]"):
        cp_path.write_text(bad)
        r = verify_chain_checkpoint(str(log), str(cp_path))
        assert r["anchored"] is False and r["reason"] == "malformed_checkpoint", bad


def test_a_log_that_grows_after_the_checkpoint_is_still_anchored(anchored):
    log, cp_path, _ = anchored
    log_access_event(str(log), "evt-new", "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01",
                     timestamp="2026-01-13T00:00:00Z")
    out = verify_chain_checkpoint(str(log), str(cp_path))
    assert out["anchored"] is True and out["records_after_checkpoint"] == 1 and out["actual_last_seq"] == 61


def test_field_tamper_is_the_chains_job_not_the_anchors(tmp_path):
    p = tmp_path / "t.jsonl"
    generate_synthetic_access_log(str(p), 60, 5, breach_mode="audit_tamper")
    cp = write_chain_checkpoint(str(p), str(tmp_path / "cp"))
    assert verify_chain_checkpoint(str(p), str(tmp_path / "cp" / CHECKPOINT_NAME))["anchored"] is True
    assert verify_audit_chain(str(p))["valid"] is False and cp["n_records"] == 60


def test_empty_log_cannot_be_checkpointed(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text("")
    with pytest.raises(ValueError):
        write_chain_checkpoint(str(p), str(tmp_path / "cp"))


def test_verify_audit_chain_accepts_an_optional_checkpoint(anchored):
    log, cp_path, _ = anchored
    assert verify_audit_chain(str(log))["valid"] is True and "anchor" not in verify_audit_chain(str(log))
    assert verify_audit_chain(str(log), checkpoint_path=str(cp_path))["anchor"]["anchored"] is True
    rewrite(log, recs(log)[:-8])
    out = verify_audit_chain(str(log), checkpoint_path=str(cp_path))
    assert out["valid"] is True and out["anchor"]["reason"] == "tail_truncated"
