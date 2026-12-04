import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.audit import generate_synthetic_access_log, log_access_event
from src.detect import run_sigma_rules

RULES = str(Path(__file__).resolve().parent.parent / "detection-rules")
OFF_WARD = "Off-Ward Access To Patient Monitoring Data"
BULK = "Bulk Alert Pull By One Account"
T0 = datetime(2026, 1, 12, 9, 0, tzinfo=timezone.utc)


def read(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


def ts(r):
    return datetime.fromisoformat(r["timestamp"].replace("Z", "+00:00"))


def pulls_log(tmp_path, n, gap_s, ward="ICU", room="ICU-01"):
    p = tmp_path / "pulls.jsonl"
    for i in range(n):
        log_access_event(str(p), f"e{i:03d}", "u-x", "nurse", ward, room, "view_alert", f"alert:{room}-{i}", timestamp=T0 + timedelta(seconds=gap_s * i))
    return str(p)


def test_clean_log_has_zero_matches(tmp_path):
    p = tmp_path / "clean.jsonl"
    generate_synthetic_access_log(str(p), 200, 42, breach=False)
    assert run_sigma_rules(str(p), RULES) == []


@pytest.mark.parametrize("seed", range(30))
def test_no_false_positives_across_clean_seeds(tmp_path, seed):
    p = tmp_path / "clean.jsonl"
    generate_synthetic_access_log(str(p), 200, seed)
    assert run_sigma_rules(str(p), RULES) == []


def test_breach_log_is_caught_by_both_rules_against_an_independent_oracle(tmp_path):
    p = tmp_path / "breach.jsonl"
    generate_synthetic_access_log(str(p), 200, 42, breach=True)
    recs = read(p)
    res = run_sigma_rules(str(p), RULES)
    assert len(res) >= 1
    assert all(set(r) == {"rule_title", "event_id", "matched"} and r["matched"] is True for r in res)

    off_ids = {r["event_id"] for r in recs if r["room_id"].split("-")[0] != r["assigned_ward"]}
    assert {r["event_id"] for r in res if r["rule_title"] == OFF_WARD} == off_ids

    pulls = sorted((r for r in recs if r["action"] == "view_alert" and r["event_id"] in off_ids), key=ts)
    bulk = [r for r in res if r["rule_title"] == BULK]
    assert [r["event_id"] for r in bulk] == [pulls[19]["event_id"]]   # the event that crosses 20


def test_base_rule_is_not_reported_on_its_own(tmp_path):
    p = tmp_path / "breach.jsonl"
    generate_synthetic_access_log(str(p), 200, 42, breach=True)
    assert "Single Alert View" not in {r["rule_title"] for r in run_sigma_rules(str(p), RULES)}


@pytest.mark.parametrize("n,expected", [(19, 0), (20, 1)])
def test_bulk_threshold_boundary(tmp_path, n, expected):
    res = run_sigma_rules(pulls_log(tmp_path, n, gap_s=10), RULES)
    assert len([r for r in res if r["rule_title"] == BULK]) == expected
    assert not [r for r in res if r["rule_title"] == OFF_WARD]      # all on-ward


def test_bulk_needs_the_burst_inside_five_minutes(tmp_path):
    slow = run_sigma_rules(pulls_log(tmp_path, 20, gap_s=20), RULES)   # spans 6m20s
    assert [r for r in slow if r["rule_title"] == BULK] == []


def test_off_ward_access_is_flagged_but_same_ward_is_not(tmp_path):
    p = tmp_path / "l.jsonl"
    log_access_event(str(p), "same", "u-1", "nurse", "ICU", "ICU-02", "view_pose", "pose:ICU-02", timestamp=T0)
    log_access_event(str(p), "other", "u-1", "nurse", "ICU", "CARD-02", "view_pose", "pose:CARD-02", timestamp=T0 + timedelta(seconds=5))
    res = run_sigma_rules(str(p), RULES)
    assert [(r["rule_title"], r["event_id"]) for r in res] == [(OFF_WARD, "other")]


def test_blank_lines_are_ignored(tmp_path):
    p = tmp_path / "l.jsonl"
    log_access_event(str(p), "x", "u-1", "nurse", "ICU", "CARD-02", "view_pose", "pose:CARD-02", timestamp=T0)
    p.write_text(p.read_text() + "\n\n")
    assert len(run_sigma_rules(str(p), RULES)) == 1


def test_missing_log_raises_file_not_found(tmp_path):
    with pytest.raises(FileNotFoundError):
        run_sigma_rules(str(tmp_path / "nope.jsonl"), RULES)


def test_missing_rules_dir_raises_file_not_found(tmp_path):
    p = tmp_path / "l.jsonl"
    p.write_text("")
    with pytest.raises(FileNotFoundError):
        run_sigma_rules(str(p), str(tmp_path / "no-rules"))


def test_empty_rules_dir_raises_value_error(tmp_path):
    (tmp_path / "rules").mkdir()
    p = tmp_path / "l.jsonl"
    p.write_text("")
    with pytest.raises(ValueError, match="no Sigma rules"):
        run_sigma_rules(str(p), str(tmp_path / "rules"))


def test_malformed_log_line_raises_with_line_number(tmp_path):
    p = tmp_path / "l.jsonl"
    log_access_event(str(p), "evt-auto-07", "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01", timestamp=T0)
    p.write_text(p.read_text() + "{not json\n")
    with pytest.raises(ValueError, match="line 2"):
        run_sigma_rules(str(p), RULES)


def test_invalid_rule_raises_value_error_not_silent_pass(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "bad.yml").write_text(
        "title: Bad\nid: 11111111-1111-4111-8111-111111111111\n"
        "logsource: {category: access_log, product: patient_safety_lab}\n"
        "detection:\n  sel: {action: view_alert}\n  condition: nope\n")
    p = tmp_path / "l.jsonl"
    log_access_event(str(p), "evt-auto-06", "u-1", "nurse", "ICU", "ICU-01", "view_alert", "alert:x", timestamp=T0)
    with pytest.raises(ValueError):
        run_sigma_rules(str(p), str(rules))


def test_shipped_rules_load_without_errors():
    from sigma.collection import SigmaCollection
    col = SigmaCollection.load_ruleset([Path(RULES)])
    titles = {r.title for r in col.rules}
    assert {OFF_WARD, BULK, "Single Alert View"} <= titles


def test_timezone_less_timestamp_raises_value_error(tmp_path):
    p = tmp_path / "l.jsonl"
    log_access_event(str(p), "naive", "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01", timestamp="2026-01-12T09:00:00")
    with pytest.raises(ValueError, match="timezone"):
        run_sigma_rules(str(p), RULES)


def test_mixed_naive_and_aware_timestamps_raise_value_error_not_type_error(tmp_path):
    p = tmp_path / "l.jsonl"
    log_access_event(str(p), "aware", "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01", timestamp="2026-01-12T09:00:00Z")
    log_access_event(str(p), "naive", "u-1", "nurse", "ICU", "ICU-01", "view_pose", "pose:ICU-01", timestamp="2026-01-12T09:00:05")
    with pytest.raises(ValueError):
        run_sigma_rules(str(p), RULES)


def test_ward_that_is_a_prefix_of_another_is_still_off_ward(tmp_path):
    p = tmp_path / "l.jsonl"
    log_access_event(str(p), "prefix", "u-1", "nurse", "CARD", "CARDIO-02", "view_pose", "pose:CARDIO-02", timestamp=T0)
    assert [(r["rule_title"], r["event_id"]) for r in run_sigma_rules(str(p), RULES)] == [(OFF_WARD, "prefix")]


def test_blank_assigned_ward_is_flagged_not_silently_allowed(tmp_path):
    p = tmp_path / "l.jsonl"
    log_access_event(str(p), "blank", "u-1", "nurse", "", "ICU-02", "view_alert", "alert:ICU-02-1", timestamp=T0)
    assert [(r["rule_title"], r["event_id"]) for r in run_sigma_rules(str(p), RULES)] == [(OFF_WARD, "blank")]


@pytest.mark.parametrize("seed", range(10))
def test_precision_and_recall_against_injected_labels(tmp_path, seed):
    """Ground truth is what the generator injected (the insider's events), computed independently of the rules."""
    p = tmp_path / "breach.jsonl"
    generate_synthetic_access_log(str(p), 200, seed, breach=True)
    recs = read(p)
    injected = {r["event_id"] for r in recs if r["room_id"].split("-")[0] != r["assigned_ward"]}
    assert len(injected) == 35

    res = run_sigma_rules(str(p), RULES)
    flagged = {r["event_id"] for r in res if r["rule_title"] == OFF_WARD}
    tp = len(flagged & injected)
    precision, recall = tp / len(flagged), tp / len(injected)
    assert (precision, recall) == (1.0, 1.0)

    bulk = [r["event_id"] for r in res if r["rule_title"] == BULK]
    assert len(bulk) == 1 and bulk[0] in injected          # the burst is found once, inside the injected events
