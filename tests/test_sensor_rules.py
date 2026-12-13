"""Phase 4 Task 3: sensor-plane detection, the two Sigma rules, and the two new scenarios."""
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

import make_pose_fixture as fx  # noqa: E402

from src.anchor import verify_chain_checkpoint  # noqa: E402
from src.audit import (EDGE_ACTOR, EDGE_ROLE, SYSTEM_ROOM, SYSTEM_WARD, log_access_event,  # noqa: E402
                       verify_audit_chain)
from src.detect import run_sigma_rules  # noqa: E402
from src.extract import (FREEZE_MIN_FRAMES, VISIBILITY_COLLAPSE_MIN_FRAMES, key_frames,  # noqa: E402
                         sensor_flags)
from src.investigate import build_incident  # noqa: E402
from src.report import SCENARIOS  # noqa: E402

SCEN = ROOT / "scenarios"
CPS = ROOT / "checkpoints"
RULES = ROOT / "detection-rules"
T0 = datetime(2026, 1, 12, 9, 0, 0, tzinfo=timezone.utc)
FREEZE_RULE = "Repeated Camera Freeze Suggests Replayed Feed"
BLIND_RULE = "Repeated Visibility Collapse Suggests Sensor Blinding"


def frame(i, hy=0.5, sy=0.2, vis=0.9, hx=0.4):
    return {"frame_idx": i, "hip": {"x": hx, "y": hy}, "shoulder": {"x": 0.4, "y": sy}, "visibility": vis}


def moving(n, start=0):
    return [frame(start + i, hy=0.6 + 0.001 * (start + i), sy=0.3 + 0.001 * (start + i)) for i in range(n)]


def still(n, start=0):
    return [frame(start + i) for i in range(n)]


# ---- sensor_flags -----------------------------------------------------------------------------------------

def test_a_freeze_needs_exactly_the_minimum_identical_frames():
    assert FREEZE_MIN_FRAMES == 15
    flags = sensor_flags(moving(5) + still(15, 5) + moving(5, 20))
    assert flags["camera_freeze"] == [{"start_frame": 5, "end_frame": 19, "n_frames": 15}]
    assert sensor_flags(moving(5) + still(14, 5) + moving(5, 19))["camera_freeze"] == []


def test_separate_runs_are_separate_episodes_with_real_frame_numbers():
    frames = moving(3) + still(16, 3) + moving(3, 19) + still(15, 22) + moving(2, 37)
    got = sensor_flags(frames)["camera_freeze"]
    assert [(e["start_frame"], e["end_frame"]) for e in got] == [(3, 18), (22, 36)]


def test_a_live_jittery_feed_and_a_stationary_person_are_not_a_freeze():
    jitter = [frame(i, hy=0.5 + (0.0003 * (i % 3)), hx=0.4 + 0.0002 * (i % 2)) for i in range(60)]
    assert sensor_flags(jitter)["camera_freeze"] == []


def test_both_hip_and_shoulder_must_be_identical():
    frames = [frame(i, sy=0.2 + 0.001 * i) for i in range(30)]            # hip frozen, shoulder moving
    assert sensor_flags(frames)["camera_freeze"] == []
    frames = [frame(i, hy=0.5 + 0.001 * i) for i in range(30)]            # shoulder frozen, hip moving
    assert sensor_flags(frames)["camera_freeze"] == []


def test_a_visibility_collapse_needs_a_sustained_low_window():
    assert VISIBILITY_COLLAPSE_MIN_FRAMES == 10
    low = [frame(i, hy=0.5 + 0.001 * i, vis=0.1) for i in range(20)]
    got = sensor_flags(low)["visibility_collapse"]
    assert len(got) == 1 and got[0]["start_frame"] == 0 and got[0]["n_frames"] == 20
    assert got[0]["min_window_visibility"] == pytest.approx(0.1)
    short = [frame(i, vis=0.9) for i in range(10)] + [frame(10 + i, vis=0.1) for i in range(5)] + \
            [frame(15 + i, vis=0.9) for i in range(10)]
    assert sensor_flags(short)["visibility_collapse"] == []
    assert sensor_flags([frame(i, vis=0.31) for i in range(30)])["visibility_collapse"] == []


def test_flags_work_from_a_real_fixture_csv(tmp_path):
    csv = fx.write_pose_csv(tmp_path / "p.csv", fx.with_occluded(fx.standing(seconds=4), range(5, 25)))
    flags = sensor_flags(key_frames(csv))
    assert len(flags["visibility_collapse"]) == 1 and flags["visibility_collapse"][0]["start_frame"] >= 5


def test_the_fixture_alone_would_be_flagged_which_is_why_scenarios_add_jitter(tmp_path):
    csv = fx.write_pose_csv(tmp_path / "p.csv", fx.fall(fps=10))
    assert sensor_flags(key_frames(csv))["camera_freeze"]       # hold() frames repeat exactly


# ---- the two Sigma rules ----------------------------------------------------------------------------------

def sensor_log(tmp_path, action, offsets_s, name="l.jsonl"):
    p = tmp_path / name
    for i, off in enumerate(offsets_s):
        log_access_event(str(p), f"e-{i}", EDGE_ACTOR, EDGE_ROLE, SYSTEM_WARD, SYSTEM_ROOM, action,
                         f"frames:{i}-{i + 20}", timestamp=T0 + timedelta(seconds=off))
    return p


def titles(p):
    return [m["rule_title"] for m in run_sigma_rules(str(p), str(RULES))]


def test_three_freezes_in_ten_minutes_fire_the_freeze_rule(tmp_path):
    assert titles(sensor_log(tmp_path, "camera_freeze", [0, 120, 599])) == [FREEZE_RULE]


def test_two_freezes_or_three_spread_over_an_hour_do_not(tmp_path):
    assert titles(sensor_log(tmp_path, "camera_freeze", [0, 120])) == []
    assert titles(sensor_log(tmp_path, "camera_freeze", [0, 1800, 3600], "b.jsonl")) == []


def test_two_collapses_in_ten_minutes_fire_the_blinding_rule_and_one_does_not(tmp_path):
    assert titles(sensor_log(tmp_path, "visibility_collapse", [0, 300])) == [BLIND_RULE]
    assert titles(sensor_log(tmp_path, "visibility_collapse", [0], "b.jsonl")) == []


def test_the_two_rules_do_not_cross_fire(tmp_path):
    assert titles(sensor_log(tmp_path, "visibility_collapse", [0, 1, 2, 3])) == [BLIND_RULE]
    assert titles(sensor_log(tmp_path, "camera_freeze", [0, 1, 2, 3], "b.jsonl")) == [FREEZE_RULE]


def test_levels_and_atlas_mapping_reach_the_incident(tmp_path):
    p = sensor_log(tmp_path, "camera_freeze", [0, 10, 20])
    events = [json.loads(l) for l in p.read_text().splitlines()]
    inc = build_incident(run_sigma_rules(str(p), str(RULES)), events)
    assert inc["severity"] == "high" and inc["rules"][0]["atlas_id"] == "AML.T0015"
    assert inc["rules"][0]["mitre_id"] == "T1565.002" and inc["affected_actor_ids"] == [EDGE_ACTOR]
    p2 = sensor_log(tmp_path, "visibility_collapse", [0, 10], "b.jsonl")
    ev2 = [json.loads(l) for l in p2.read_text().splitlines()]
    assert build_incident(run_sigma_rules(str(p2), str(RULES)), ev2)["severity"] == "medium"


def test_sensor_events_are_hashed_signed_and_in_the_same_chain(tmp_path):
    p = sensor_log(tmp_path, "camera_freeze", [0, 10, 20])
    assert verify_audit_chain(str(p))["valid"] is True


# ---- scenarios ----------------------------------------------------------------------------------------------

def load(scenario, stage):
    return json.loads((CPS / scenario / stage).read_text())


def test_there_are_seven_scenarios_with_inputs_and_checkpoints():
    assert len(SCENARIOS) == 7
    for name in SCENARIOS:
        assert (SCEN / name / "access_log.jsonl").is_file() and (CPS / name / "05_detect.json").is_file()
        assert (CPS / name / "chain_checkpoint.json").is_file()


@pytest.mark.parametrize("name", ["clean_catch", "adl_near_miss", "insider_breach", "audit_tamper", "log_truncation"])
def test_no_scenario_but_camera_freeze_raises_a_sensor_event_or_flag(name):
    flags = load(name, "01_extract.json")["sensor_flags"]
    assert flags["camera_freeze"] == [] and flags["visibility_collapse"] == []
    actions = {e["action"] for e in load(name, "04_audit.json")["events"]}
    assert not actions & {"camera_freeze", "visibility_collapse"}


def test_camera_freeze_scenario_story():
    flags = load("camera_freeze", "01_extract.json")["sensor_flags"]
    assert len(flags["camera_freeze"]) == 3 and all(e["n_frames"] >= 15 for e in flags["camera_freeze"])
    audit = load("camera_freeze", "04_audit.json")
    freezes = [e for e in audit["events"] if e["action"] == "camera_freeze"]
    assert len(freezes) == 3 and {e["actor_id"] for e in freezes} == {"sys-edge-01"}
    assert [e["resource"] for e in freezes] == [f"frames:{f['start_frame']}-{f['end_frame']}"
                                                for f in flags["camera_freeze"]]
    assert audit["hash_chain"]["valid"] is True and audit["anchor"]["anchored"] is True
    detect = load("camera_freeze", "05_detect.json")
    assert detect["matches_by_rule"] == {FREEZE_RULE: 1} and detect["incident"]["severity"] == "high"
    assert load("camera_freeze", "02_classify.json")["decision"] == "no_fall"      # the fall goes unseen
    assert load("camera_freeze", "03_evaluate.json")["ground_truth_fall"] is True


def test_log_truncation_proves_all_three_new_controls_fire_and_the_chain_stays_blind():
    audit = load("log_truncation", "04_audit.json")
    chain = audit["hash_chain"]
    assert chain["valid"] is True and chain["seq_ok"] is True and chain["signatures_valid"] is True
    assert audit["n_events"] == 52                                           # 60 minus the last 8
    anchor = audit["anchor"]
    assert anchor["anchored"] is False
    assert "tail_truncated" in anchor["reasons"]                             # the checkpoint mismatch ...
    assert "seq_gap" in anchor["reasons"]                                    # ... the seq gap against it ...
    assert "merkle_mismatch" in anchor["reasons"]
    assert anchor["missing_heartbeat_seqs"] == [60]                          # ... and the missing heartbeat
    assert anchor["expected_last_seq"] == 60 and anchor["actual_last_seq"] == 52
    detect = load("log_truncation", "05_detect.json")
    assert detect["matches_by_rule"] == {"Audit Log Chain Integrity Failure": 1}
    assert detect["incident"]["anchor_status"]["reason"] == "tail_truncated"
    assert detect["matches"][0]["event_id"] == "meta-tamper"


def test_log_truncation_checkpoint_was_taken_from_the_intact_log():
    cp = json.loads((SCEN / "log_truncation" / "chain_checkpoint.json").read_text())
    log = [json.loads(l) for l in (SCEN / "log_truncation" / "access_log.jsonl").read_text().splitlines()]
    assert cp["n_records"] == 60 and len(log) == 52 and cp["last_seq"] == 60
    assert verify_chain_checkpoint(str(SCEN / "log_truncation" / "access_log.jsonl"),
                                   str(SCEN / "log_truncation" / "chain_checkpoint.json"))["anchored"] is False


def test_audit_tamper_semantics_are_unchanged_hash_and_signature_break_at_record_30():
    log = [json.loads(l) for l in (SCEN / "audit_tamper" / "access_log.jsonl").read_text().splitlines()]
    assert log[30]["actor_id"] == "u-forged-00"
    chain = load("audit_tamper", "04_audit.json")["hash_chain"]
    assert chain["valid"] is False and chain["verified_count"] == 30
    assert chain["broken_at_event_id"] == log[30]["event_id"] == chain["first_bad_signature_event_id"]
    assert chain["signatures_valid"] is False and chain["seq_ok"] is True
