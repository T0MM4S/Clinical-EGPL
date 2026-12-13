import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.audit import generate_synthetic_access_log, log_access_event, verify_audit_chain
from src.detect import run_sigma_rules
from src.investigate import (CORRELATION_WINDOW_SECONDS, build_incident, build_incident_from_group,
                             correlate_incidents)
from src.rule_catalog import load_catalog

RULES = str(Path(__file__).resolve().parent.parent / "detection-rules")
T0 = datetime(2026, 1, 12, 9, 0, tzinfo=timezone.utc)


def events_of(path):
    return [json.loads(l) for l in Path(path).read_text().splitlines()]


def ts(e):
    return datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00"))


def incident_for(tmp_path, mode, n=200, seed=42):
    p = tmp_path / f"{mode}.jsonl"
    generate_synthetic_access_log(str(p), n, seed, breach_mode=mode)
    return build_incident(run_sigma_rules(str(p), RULES), events_of(p), verify_audit_chain(str(p))), p


def test_no_matches_means_no_incident(tmp_path):
    assert incident_for(tmp_path, "none")[0] is None


def test_insider_incident_joins_catalog_mitre_and_actions(tmp_path):
    inc, _ = incident_for(tmp_path, "insider")
    cat = load_catalog()
    assert inc["severity"] == "high"                      # highest of medium (off-ward) and high (bulk)
    by_title = {r["title"]: r for r in inc["rules"]}
    assert set(by_title) == {"Off-Ward Access To Patient Monitoring Data",
                             "Bulk Telemetry Exfiltration By One Account"}
    for title, r in by_title.items():
        assert r["mitre_id"] == cat[title]["mitre_id"] and r["action"] == cat[title]["action"]
        assert r["level"] == cat[title]["level"]
    assert by_title["Off-Ward Access To Patient Monitoring Data"]["n_matches"] == 35
    assert inc["affected_actor_ids"] == ["u-nurse-01"]
    assert inc["recommended_actions"] == sorted(set(inc["recommended_actions"]), key=inc["recommended_actions"].index)
    assert len(inc["recommended_actions"]) == 2


def test_timeline_is_matched_events_plus_same_actor_neighbours_within_five_minutes(tmp_path):
    p = tmp_path / "l.jsonl"
    # u-1 browses CARD at 09:00; has an on-ward event 4 min later (in window) and 20 min later (out);
    # u-2 has an on-ward event at the same minute (other actor: excluded).
    log_access_event(str(p), "m", "u-1", "nurse", "ICU", "CARD-01", "view_pose", "pose:CARD-01", timestamp=T0)
    log_access_event(str(p), "near", "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01", timestamp=T0 + timedelta(minutes=4))
    log_access_event(str(p), "far", "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01", timestamp=T0 + timedelta(minutes=20))
    log_access_event(str(p), "other", "u-2", "nurse", "CARD", "CARD-01", "view_pose", "pose:CARD-01", timestamp=T0 + timedelta(seconds=30))
    evs = events_of(p)
    inc = build_incident(run_sigma_rules(str(p), RULES), evs, verify_audit_chain(str(p)))
    assert [e["event_id"] for e in inc["timeline"]] == ["m", "near"]
    assert [ts(e) for e in inc["timeline"]] == sorted(ts(e) for e in inc["timeline"])


def test_timeline_has_no_duplicates_when_many_matches_overlap(tmp_path):
    inc, _ = incident_for(tmp_path, "insider")
    ids = [e["event_id"] for e in inc["timeline"]]
    assert len(ids) == len(set(ids)) and len(ids) >= 35


def test_tamper_incident_handles_the_synthetic_event_and_is_critical(tmp_path):
    inc, p = incident_for(tmp_path, "audit_tamper", n=60, seed=5)
    assert inc["severity"] == "critical"
    assert inc["chain_status"]["valid"] is False and inc["chain_status"]["broken_at_event_id"]
    synth = [e for e in inc["timeline"] if e.get("synthetic")]
    assert [e["event_id"] for e in synth] == ["meta-tamper"]
    assert inc["rules"][0]["mitre_id"] == "T1070"
    assert inc["affected_actor_ids"] == []                  # a synthetic event names no actor


def test_incident_id_is_deterministic_and_content_derived(tmp_path):
    a, _ = incident_for(tmp_path, "insider", seed=42)
    b, _ = incident_for(tmp_path, "insider", seed=42)
    c, _ = incident_for(tmp_path, "insider", seed=43)
    assert a["incident_id"] == b["incident_id"] != c["incident_id"]
    assert a["incident_id"].startswith("INC-")


def test_build_incident_does_not_mutate_its_inputs(tmp_path):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 200, 42, breach_mode="insider")
    evs, ms = events_of(p), run_sigma_rules(str(p), RULES)
    before = copy.deepcopy((evs, ms))
    build_incident(ms, evs)
    assert (evs, ms) == before


def test_unknown_rule_title_is_an_error_not_a_blank(tmp_path):
    with pytest.raises(ValueError, match="catalog"):
        build_incident([{"rule_title": "Mystery Rule", "event_id": "x", "matched": True}], [])


def test_chain_status_is_optional(tmp_path):
    p = tmp_path / "l.jsonl"
    generate_synthetic_access_log(str(p), 200, 42, breach_mode="insider")
    inc = build_incident(run_sigma_rules(str(p), RULES), events_of(p))
    assert inc["chain_status"] is None


# ---- Phase 5: cross-plane correlation --------------------------------------------------------------------------

BG = "Repeated Break-Glass Access By One Account"
FREEZE = "Repeated Camera Freeze Suggests Replayed Feed"
TAMPER_RULE = "Audit Log Chain Integrity Failure"
OFF_WARD = "Off-Ward Access To Patient Monitoring Data"
BULK = "Bulk Telemetry Exfiltration By One Account"


def ev(event_id, stamp, actor="u-1", action="view_pose"):
    return {"event_id": event_id, "timestamp": stamp, "actor_id": actor, "role": "nurse", "assigned_ward": "ICU",
            "room_id": "ICU-01", "action": action, "resource": "pose:ICU-01"}


def m(title, event_id):
    return {"rule_title": title, "event_id": event_id, "matched": True}


def test_correlate_merges_cross_plane_chain_within_window():
    matches = [m(BG, "e1"), m(FREEZE, "e2"), m(TAMPER_RULE, "e3")]
    events = [ev("e1", "2026-01-01T00:00:00Z"), ev("e2", "2026-01-01T00:01:00Z"), ev("e3", "2026-01-01T00:02:00Z")]
    groups = correlate_incidents(matches, events, window_seconds=300)
    assert len(groups) == 1
    assert len(groups[0]) == 3


def test_correlate_keeps_distant_matches_separate():
    matches = [m(BG, "e1"), m(FREEZE, "e2")]
    events = [ev("e1", "2026-01-01T00:00:00Z"), ev("e2", "2026-01-01T00:07:00Z")]
    assert len(correlate_incidents(matches, events, window_seconds=300)) == 2


def test_correlate_window_boundary_is_inclusive():
    matches = [m(BG, "e1"), m(FREEZE, "e2")]
    exact = [ev("e1", "2026-01-01T00:00:00Z"), ev("e2", "2026-01-01T00:05:00Z")]       # gap == 300 s: merges
    over = [ev("e1", "2026-01-01T00:00:00Z"), ev("e2", "2026-01-01T00:05:01Z")]        # gap == 301 s: splits
    assert len(correlate_incidents(matches, exact)) == 1
    assert len(correlate_incidents(matches, over)) == 2
    assert CORRELATION_WINDOW_SECONDS == 300
    assert len(correlate_incidents(matches, over, window_seconds=301)) == 1           # configurable, not hidden


def test_correlate_is_transitive_and_ignores_actor():
    matches = [m(BG, "e1"), m(FREEZE, "e2"), m(TAMPER_RULE, "e3")]
    events = [ev("e1", "2026-01-01T00:00:00Z", actor="u-1"), ev("e2", "2026-01-01T00:04:00Z", actor="sys-edge-01"),
              ev("e3", "2026-01-01T00:08:00Z", actor="u-9")]     # e1 to e3 is 480 s, but each step is 240 s
    assert [len(g) for g in correlate_incidents(matches, events)] == [3]


def test_correlate_sorts_by_time_not_input_order_and_never_mutates_inputs():
    matches = [m(TAMPER_RULE, "e3"), m(BG, "e1"), m(FREEZE, "e2")]
    events = [ev("e3", "2026-01-01T00:02:00Z"), ev("e1", "2026-01-01T00:00:00Z"), ev("e2", "2026-01-01T00:01:00Z")]
    before = copy.deepcopy((matches, events))
    groups = correlate_incidents(matches, events)
    assert [x["event_id"] for x in groups[0]] == ["e1", "e2", "e3"]
    assert (matches, events) == before


def test_correlate_places_synthetic_matches_by_their_own_timestamp_or_leaves_them_out():
    events = [ev("e1", "2026-01-01T00:00:00Z")]
    with_ts = {**m(TAMPER_RULE, "meta-tamper"), "timestamp": "2026-01-01T00:02:00Z"}
    without = {**m(TAMPER_RULE, "meta-tamper"), "timestamp": None}
    assert [len(g) for g in correlate_incidents([m(BG, "e1"), with_ts], events)] == [2]
    groups = correlate_incidents([m(BG, "e1"), without], events)
    assert [len(g) for g in groups] == [1]               # unplaceable: in no group


def test_correlate_empty_and_single():
    assert correlate_incidents([], []) == []
    assert len(correlate_incidents([m(BG, "e1")], [ev("e1", "2026-01-01T00:00:00Z")])) == 1


def test_build_incident_escalates_only_on_distinct_planes():
    catalog = load_catalog()
    events = [ev("e1", "2026-01-01T00:00:00Z"), ev("e2", "2026-01-01T00:01:00Z"), ev("e3", "2026-01-01T00:02:00Z")]
    cross = build_incident_from_group([m(OFF_WARD, "e1"), m(FREEZE, "e2")], events, catalog)      # access + sensor
    same = build_incident_from_group([m(OFF_WARD, "e1"), m(BULK, "e3")], events, catalog)         # access + access
    assert cross["severity"] == "critical"
    assert same["severity"] == "high"                  # the highest member level (bulk is high), not critical
    assert same["severity"] == max((catalog[t]["level"] for t in (OFF_WARD, BULK)), key=LEVELS_ORDER.index)
    assert [s["plane"] for s in cross["chain_stages"]] == ["access", "sensor"]
    assert [s["plane"] for s in same["chain_stages"]] == ["access", "access"]


LEVELS_ORDER = ("informational", "low", "medium", "high", "critical")


def test_group_incident_keeps_build_incident_shape_and_adds_chain_stages_in_time_order():
    catalog = load_catalog()
    events = [ev("e1", "2026-01-01T00:00:00Z"), ev("e2", "2026-01-01T00:01:00Z")]
    group = [m(FREEZE, "e2"), m(BG, "e1")]                           # deliberately out of order
    inc = build_incident_from_group(group, events, catalog, chain_status={"valid": True})
    plain = build_incident(group, events, {"valid": True})
    assert list(inc)[:-1] == list(plain) and list(inc)[-1] == "chain_stages"
    assert inc["incident_id"] == plain["incident_id"] and inc["chain_status"] == {"valid": True}
    assert inc["chain_stages"] == [
        {"rule_title": BG, "plane": "access", "event_id": "e1", "timestamp": "2026-01-01T00:00:00Z"},
        {"rule_title": FREEZE, "plane": "sensor", "event_id": "e2", "timestamp": "2026-01-01T00:01:00Z"}]
    assert plain["severity"] == "high"                                # build_incident itself is untouched


def test_group_incident_rejects_unknown_rules_unplaceable_matches_and_empty_groups():
    catalog = load_catalog()
    events = [ev("e1", "2026-01-01T00:00:00Z")]
    with pytest.raises(ValueError):
        build_incident_from_group([], events, catalog)
    with pytest.raises(ValueError, match="no timestamp"):
        build_incident_from_group([{**m(TAMPER_RULE, "meta-tamper"), "timestamp": None}], events, catalog)
    with pytest.raises(ValueError, match="catalog"):
        build_incident_from_group([m("No Such Rule", "e1")], events, catalog)
