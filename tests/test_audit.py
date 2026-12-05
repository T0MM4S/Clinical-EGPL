import json
from datetime import datetime, timedelta, timezone

import pytest

from src.audit import (ALLOWED_ACTIONS, BREACH_EVENTS, KEYS, generate_synthetic_access_log,
                       log_access_event)


def read(path):
    return [json.loads(line) for line in open(path).read().splitlines()]


def ts(rec):
    return datetime.fromisoformat(rec["timestamp"].replace("Z", "+00:00"))


def ward_of(room_id):
    return room_id.split("-")[0]


def test_log_access_event_writes_exact_keys_in_order_and_returns_none(tmp_path):
    p = tmp_path / "a.jsonl"
    result = log_access_event(str(p), "evt-1", "u-1", "nurse", "ICU", "ICU-03", "view_alert",
                              "alert:ICU-03-1001", timestamp="2026-01-12T09:00:00Z")
    assert result is None
    line = p.read_text().strip()
    rec = json.loads(line)
    assert list(rec) == ["event_id", "timestamp", "actor_id", "role", "assigned_ward",
                         "room_id", "action", "resource", "incident_id", "prev_hash", "record_hash"]
    assert list(rec) == list(KEYS)
    hashes = {k: rec.pop(k) for k in ("prev_hash", "record_hash")}
    assert rec == {"event_id": "evt-1", "timestamp": "2026-01-12T09:00:00Z", "actor_id": "u-1",
                   "role": "nurse", "assigned_ward": "ICU", "room_id": "ICU-03", "action": "view_alert",
                   "resource": "alert:ICU-03-1001", "incident_id": None}
    assert hashes["prev_hash"] == "0" * 64 and len(hashes["record_hash"]) == 64
    assert '"incident_id": null' in line


def test_log_access_event_appends_and_stamps_utc_time_by_default(tmp_path):
    p = tmp_path / "a.jsonl"
    before = datetime.now(timezone.utc) - timedelta(seconds=2)
    log_access_event(str(p), "evt-1", "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01")
    log_access_event(str(p), "evt-2", "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01")
    recs = read(p)
    assert [r["event_id"] for r in recs] == ["evt-1", "evt-2"]
    assert recs[0]["timestamp"].endswith("Z")
    assert before <= ts(recs[0]) <= datetime.now(timezone.utc) + timedelta(seconds=2)


@pytest.mark.parametrize("event_id", ["", None, "   "])
def test_event_id_is_required(tmp_path, event_id):
    p = tmp_path / "a.jsonl"
    with pytest.raises(ValueError):
        log_access_event(str(p), event_id, "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01")
    assert not p.exists()


@pytest.mark.parametrize("resource", ["video:ICU-01", "clip.mp4", "stream/raw_video/ICU-01"])
def test_raw_video_resources_are_refused(tmp_path, resource):
    p = tmp_path / "a.jsonl"
    with pytest.raises(ValueError):
        log_access_event(str(p), "evt-1", "u-1", "nurse", "ICU", "ICU-01", "view_pose", resource)
    assert not p.exists()


def test_unknown_action_is_refused(tmp_path):
    with pytest.raises(ValueError):
        log_access_event(str(tmp_path / "a.jsonl"), "evt-1", "u-1", "nurse", "ICU", "ICU-01", "delete_all", "pose:x")


def test_generator_is_deterministic_per_seed(tmp_path):
    a, b, c = (tmp_path / n for n in ("a.jsonl", "b.jsonl", "c.jsonl"))
    generate_synthetic_access_log(str(a), 200, 42)
    generate_synthetic_access_log(str(b), 200, 42)
    generate_synthetic_access_log(str(c), 200, 43)
    assert a.read_bytes() == b.read_bytes()
    assert a.read_bytes() != c.read_bytes()


@pytest.mark.parametrize("breach", [False, True])
def test_generator_writes_exactly_n_valid_unique_sorted_events(tmp_path, breach):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 200, 42, breach=breach)
    recs = read(p)
    assert len(recs) == 200
    assert all(list(r) == list(KEYS) and r["incident_id"] is None for r in recs)
    assert recs[0]["prev_hash"] == "0" * 64
    assert all(b["prev_hash"] == a["record_hash"] for a, b in zip(recs, recs[1:]))
    assert len({r["event_id"] for r in recs}) == 200
    assert [ts(r) for r in recs] == sorted(ts(r) for r in recs)
    assert all(r["action"] in ALLOWED_ACTIONS for r in recs)
    assert not any("video" in r["resource"] or r["resource"].endswith(".mp4") for r in recs)


def test_clean_log_is_all_on_ward_within_clinical_hours(tmp_path):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 200, 42)
    for r in read(p):
        assert ward_of(r["room_id"]) == r["assigned_ward"]
        assert 7 <= ts(r).hour < 19


@pytest.mark.parametrize("seed", range(30))
def test_clean_logs_never_contain_a_bulk_burst(tmp_path, seed):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 200, seed)
    alerts = {}
    for r in read(p):
        if r["action"] == "view_alert":
            alerts.setdefault(r["actor_id"], []).append(ts(r))
    for times in alerts.values():
        for i, t in enumerate(times):
            assert sum(1 for u in times[i:] if u - t <= timedelta(minutes=5)) < 10


def test_breach_log_contains_off_ward_access_and_a_bulk_alert_burst(tmp_path):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 200, 42, breach=True)
    recs = read(p)
    off = [r for r in recs if ward_of(r["room_id"]) != r["assigned_ward"]]
    assert len(off) == BREACH_EVENTS
    assert len({r["actor_id"] for r in off}) == 1
    pulls = sorted(ts(r) for r in off if r["action"] == "view_alert")
    assert len(pulls) >= 20 and pulls[19] - pulls[0] <= timedelta(minutes=5)


def test_breach_needs_enough_events(tmp_path):
    with pytest.raises(ValueError):
        generate_synthetic_access_log(str(tmp_path / "l.jsonl"), BREACH_EVENTS - 1, 1, breach=True)


def test_zero_events_writes_empty_file(tmp_path):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 0, 1)
    assert p.read_text() == ""
