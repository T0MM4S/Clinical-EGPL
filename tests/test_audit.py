import json
from datetime import datetime, timedelta, timezone

import pytest

from src.audit import (ALLOWED_ACTIONS, BREACH_EVENTS, BREACH_MIN_EVENTS, BREACH_MODES, KEYS, ROLES, SYSTEM_ACTIONS,
                       _real_events,
                       verify_audit_chain, generate_synthetic_access_log,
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
    assert list(rec) == ["event_id", "seq", "timestamp", "actor_id", "role", "assigned_ward",
                         "room_id", "action", "resource", "incident_id", "key_id", "prev_hash", "record_hash",
                         "signature"]
    assert list(rec) == list(KEYS)
    assert len(rec["signature"]) == 128 and rec["key_id"] == "dev-ec-p256-01"
    hashes = {k: rec.pop(k) for k in ("prev_hash", "record_hash", "signature")}
    assert rec == {"event_id": "evt-1", "seq": 1, "key_id": "dev-ec-p256-01", "timestamp": "2026-01-12T09:00:00Z", "actor_id": "u-1",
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


@pytest.mark.parametrize("mode", ["none", "insider"])
def test_generator_writes_exactly_n_valid_unique_sorted_events(tmp_path, mode):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 200, 42, breach_mode=mode)
    recs = read(p)
    assert len(recs) == 200
    assert all(list(r) == list(KEYS) and r["incident_id"] is None for r in recs)
    assert recs[0]["prev_hash"] == "0" * 64
    assert all(b["prev_hash"] == a["record_hash"] for a, b in zip(recs, recs[1:]))
    assert len({r["event_id"] for r in recs}) == 200
    assert [ts(r) for r in recs] == sorted(ts(r) for r in recs)
    assert all(r["action"] in ALLOWED_ACTIONS + SYSTEM_ACTIONS for r in recs)
    assert [r["seq"] for r in recs] == list(range(1, 201))
    assert not any("video" in r["resource"] or r["resource"].endswith(".mp4") for r in recs)


def test_clean_log_is_on_ward_except_charge_nurses_within_clinical_hours(tmp_path):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 400, 42)
    for r in read(p):
        if r["role"] != "charge_nurse":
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
    generate_synthetic_access_log(str(p), 200, 42, breach_mode="insider")
    recs = read(p)
    off = [r for r in recs if ward_of(r["room_id"]) != r["assigned_ward"] and r["role"] != "charge_nurse"]
    assert len(off) == BREACH_EVENTS
    assert len({r["actor_id"] for r in off}) == 1
    pulls = sorted(ts(r) for r in off if r["action"] == "view_alert")
    assert len(pulls) >= 20 and pulls[19] - pulls[0] <= timedelta(minutes=5)


def test_breach_needs_enough_events(tmp_path):
    with pytest.raises(ValueError):
        generate_synthetic_access_log(str(tmp_path / "l.jsonl"), BREACH_EVENTS - 1, 1, breach_mode="insider")


def test_zero_events_writes_empty_file(tmp_path):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 0, 1)
    assert p.read_text() == ""


# ---- Phase 2 Task 4: roles, break_glass, breach modes ----

def test_role_enum_is_exact():
    assert ROLES == ("nurse", "physician", "virtual_sitter", "charge_nurse", "secops_admin")


def test_break_glass_is_an_allowed_action_and_unknown_still_refused(tmp_path):
    assert "break_glass" in ALLOWED_ACTIONS
    p = tmp_path / "a.jsonl"
    log_access_event(str(p), "e1", "u-1", "physician", "ICU", "ICU-01", "break_glass", "pose:ICU-01")
    with pytest.raises(ValueError):
        log_access_event(str(p), "e2", "u-1", "physician", "ICU", "ICU-01", "wipe", "pose:ICU-01")


def test_modes_and_minimums_are_declared():
    assert BREACH_MODES == ("none", "insider", "bulk_exfil", "break_glass", "audit_tamper")
    assert set(BREACH_MIN_EVENTS) == set(BREACH_MODES)
    # n_events counts heartbeats too, so the insider pattern needs a few more records than its 35 events.
    assert _real_events(BREACH_MIN_EVENTS["insider"]) == BREACH_EVENTS
    assert _real_events(BREACH_MIN_EVENTS["insider"] - 1) < BREACH_EVENTS


def test_old_breach_keyword_is_gone_and_unknown_mode_refused(tmp_path):
    with pytest.raises(TypeError):
        generate_synthetic_access_log(str(tmp_path / "l.jsonl"), 50, 1, breach=True)
    with pytest.raises(ValueError):
        generate_synthetic_access_log(str(tmp_path / "l.jsonl"), 50, 1, breach_mode="chaos")


@pytest.mark.parametrize("mode", [m for m in ("insider", "bulk_exfil", "break_glass", "audit_tamper")])
def test_every_mode_needs_its_minimum_events_and_works_at_it(tmp_path, mode):
    need = BREACH_MIN_EVENTS[mode]
    with pytest.raises(ValueError):
        generate_synthetic_access_log(str(tmp_path / "a.jsonl"), need - 1, 1, breach_mode=mode)
    p = tmp_path / "b.jsonl"
    generate_synthetic_access_log(str(p), need, 1, breach_mode=mode)
    assert len(read(p)) == need


def test_clean_log_uses_every_role_and_only_charge_nurses_cross_wards(tmp_path):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 600, 42)
    recs = read(p)
    assert {r["role"] for r in recs} == set(ROLES)
    crossers = {r["role"] for r in recs if ward_of(r["room_id"]) != r["assigned_ward"]}
    assert crossers == {"charge_nurse"}


def test_bulk_exfil_mode_is_a_pose_burst_on_the_insiders_own_ward(tmp_path):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 200, 5, breach_mode="bulk_exfil")
    recs = read(p)
    poses = {}
    for r in recs:
        if r["action"] == "view_pose":
            poses.setdefault(r["actor_id"], []).append(r)
    worst = max(poses.values(), key=lambda rs: max(
        sum(1 for u in rs if 0 <= (ts(u) - ts(t)).total_seconds() <= 300) for t in rs))
    burst = max(sum(1 for u in worst if 0 <= (ts(u) - ts(t)).total_seconds() <= 300) for t in worst)
    assert burst >= 20
    assert verify_audit_chain(str(p))["valid"] is True


def test_break_glass_mode_repeats_overrides_by_one_account(tmp_path):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 200, 5, breach_mode="break_glass")
    bg = [r for r in read(p) if r["action"] == "break_glass"]
    by = {}
    for r in bg:
        by.setdefault(r["actor_id"], []).append(ts(r))
    top = max(by.values(), key=len)
    assert sum(1 for t in top if t - min(top) <= timedelta(hours=1)) >= 5


def test_audit_tamper_mode_produces_a_log_that_fails_verification(tmp_path):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 60, 5, breach_mode="audit_tamper")
    out = verify_audit_chain(str(p))
    assert out["valid"] is False and out["broken_at_event_id"] is not None
    assert len(read(p)) == 60


def test_tamper_mode_is_deterministic(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    generate_synthetic_access_log(str(a), 60, 5, breach_mode="audit_tamper")
    generate_synthetic_access_log(str(b), 60, 5, breach_mode="audit_tamper")
    assert a.read_bytes() == b.read_bytes()


@pytest.mark.parametrize("n", [200, 1000])
@pytest.mark.parametrize("seed", range(30))
def test_calibration_clean_traffic_stays_under_rule_thresholds(tmp_path, n, seed):
    """Thresholds are set above the empirical maximum of normal traffic (see detection-rules/)."""
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), n, seed)
    views, glass = {}, {}
    for r in read(p):
        if r["action"] in ("view_alert", "view_pose"):
            views.setdefault(r["actor_id"], []).append(ts(r))
        elif r["action"] == "break_glass":
            glass.setdefault(r["actor_id"], []).append(ts(r))
    for times in views.values():
        assert max(sum(1 for u in times if 0 <= (u - t).total_seconds() < 300) for t in times) < 20
    for times in glass.values():
        assert max(sum(1 for u in times if timedelta(0) <= u - t < timedelta(hours=1)) for t in times) < 5
