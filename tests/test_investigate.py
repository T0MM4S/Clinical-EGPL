import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.audit import generate_synthetic_access_log, log_access_event, verify_audit_chain
from src.detect import run_sigma_rules
from src.investigate import build_incident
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
