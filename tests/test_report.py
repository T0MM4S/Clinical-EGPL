import importlib.util
import json
from pathlib import Path

import pytest

from src.classify import classify_fall
from src.detect import run_sigma_rules
from src.report import SCENARIOS, export_all, export_checkpoints

ROOT = Path(__file__).resolve().parent.parent
FILES = ["01_extract.json", "02_classify.json", "03_evaluate.json",
         "04_audit.json", "05_detect.json", "06_report.json"]
STAGES = ["extract", "classify", "evaluate", "audit", "detect", "report"]


@pytest.fixture
def uri(tmp_path):
    return (tmp_path / "mlruns").as_uri()


def export(tmp_path, uri, name):
    out = tmp_path / "out"
    export_checkpoints(name, str(out), tracking_uri=uri)
    return out / name


def load(d, fname):
    return json.loads((d / fname).read_text())


def test_scenarios_are_the_seven_named_ones():
    assert tuple(SCENARIOS) == ("clean_catch", "adl_near_miss", "insider_breach", "audit_tamper",
                                "log_truncation", "camera_freeze", "kill_chain")


@pytest.mark.parametrize("name", SCENARIOS)
def test_exports_six_ordered_checkpoints_per_scenario(tmp_path, uri, name):
    d = export(tmp_path, uri, name)
    assert sorted(p.name for p in d.iterdir()) == sorted(FILES + ["chain_checkpoint.json"])
    for fname, stage in zip(FILES, STAGES):
        doc = load(d, fname)
        assert doc["stage"] == stage and doc["scenario"] == name


def test_clean_catch_story(tmp_path, uri):
    d = export(tmp_path, uri, "clean_catch")
    c = load(d, "02_classify.json")
    assert c["decision"] == "fall" and c["first_fall_time_s"] is not None
    e = load(d, "03_evaluate.json")
    assert e["sensitivity"] == 1.0 and e["specificity"] is None and e["n_clips"] == 1
    assert load(d, "05_detect.json")["verdict"] == "clear"


def test_near_miss_is_correctly_not_flagged(tmp_path, uri):
    d = export(tmp_path, uri, "adl_near_miss")
    c = load(d, "02_classify.json")
    assert c["decision"] == "no_fall" and c["peak_score"] == 0.0
    e = load(d, "03_evaluate.json")
    assert e["specificity"] == 1.0 and e["sensitivity"] is None
    assert e["false_alarms_per_hour"] == 0.0
    assert load(d, "05_detect.json")["verdict"] == "clear"


def test_insider_breach_is_caught_by_both_rules(tmp_path, uri):
    d = export(tmp_path, uri, "insider_breach")
    det = load(d, "05_detect.json")
    assert det["verdict"] == "alert"
    assert det["n_matches"] == 36
    assert det["matches_by_rule"] == {
        "Off-Ward Access To Patient Monitoring Data": 35,
        "Bulk Telemetry Exfiltration By One Account": 1,
    }
    assert {m["actor_id"] for m in det["matches"]} == {"u-nurse-01"}
    assert all({"rule_title", "event_id", "matched", "timestamp", "room_id", "action"} <= set(m)
               for m in det["matches"])
    from src.rule_catalog import load_catalog
    assert {r["title"] for r in det["rules"]} >= set(load_catalog())      # all six reportable rules are listed
    assert set(det["matches_by_rule"]) <= {r["title"] for r in det["rules"]}


def test_checkpoints_match_direct_pipeline_calls(tmp_path, uri):
    """The report visualises the pipeline; it must not reimplement or invent numbers."""
    d = export(tmp_path, uri, "insider_breach")
    src = ROOT / "scenarios" / "insider_breach"
    assert load(d, "02_classify.json")["frames"] == classify_fall(str(src / "pose.csv"), 10.0)
    direct = run_sigma_rules(str(src / "access_log.jsonl"), str(ROOT / "detection-rules"))
    got = [{k: m[k] for k in ("rule_title", "event_id", "matched")} for m in load(d, "05_detect.json")["matches"]]
    assert got == direct
    audit = load(d, "04_audit.json")
    assert audit["n_events"] == len((src / "access_log.jsonl").read_text().splitlines())


def test_privacy_and_honesty_are_stated_in_the_checkpoints(tmp_path, uri):
    d = export(tmp_path, uri, "clean_catch")
    x = load(d, "01_extract.json")
    assert x["raw_frames_persisted"] == 0 and x["data_source"] == "synthetic_pose_fixture"
    assert x["n_landmarks_per_frame"] == 33
    assert "caveat" in load(d, "03_evaluate.json")
    rep = load(d, "06_report.json")
    assert rep["caveats"] and any("synthetic" in c.lower() for c in rep["caveats"])
    assert any("clinical" in c.lower() for c in rep["caveats"])


def test_audit_checkpoint_never_contains_raw_video(tmp_path, uri):
    d = export(tmp_path, uri, "insider_breach")
    events = load(d, "04_audit.json")["events"]
    assert not any("video" in e["resource"] for e in events)
    assert events[0]["prev_hash"] == "0" * 64
    assert all(b["prev_hash"] == a["record_hash"] for a, b in zip(events, events[1:]))
    chain = load(d, "04_audit.json")["hash_chain"]
    assert chain == {"algorithm": "sha256", "genesis": "0" * 64, "valid": True,
                     "verified_count": len(events), "broken_at_event_id": None, "seq_ok": True,
                     "signatures_valid": True, "first_bad_seq": None, "first_bad_signature_event_id": None}


def test_export_is_byte_for_byte_deterministic(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    export_checkpoints("insider_breach", str(a), tracking_uri=(tmp_path / "m1").as_uri())
    export_checkpoints("insider_breach", str(b), tracking_uri=(tmp_path / "m2").as_uri())
    for f in FILES:
        assert (a / "insider_breach" / f).read_bytes() == (b / "insider_breach" / f).read_bytes()


def test_export_logs_an_mlflow_run_per_scenario(tmp_path, uri):
    from mlflow.tracking import MlflowClient
    export(tmp_path, uri, "clean_catch")
    c = MlflowClient(tracking_uri=uri)
    exp = c.get_experiment_by_name("patient-safety-ai-lab")
    runs = c.search_runs([exp.experiment_id])
    assert [r.info.run_name for r in runs] == ["clean_catch"]
    assert runs[0].data.metrics["sensitivity"] == 1.0


def test_export_all_writes_every_scenario(tmp_path, uri):
    export_all(str(tmp_path / "all"), tracking_uri=uri)
    assert sorted(p.name for p in (tmp_path / "all").iterdir()) == sorted(SCENARIOS)


def test_unknown_scenario_raises_value_error(tmp_path, uri):
    with pytest.raises(ValueError):
        export_checkpoints("not_a_scenario", str(tmp_path), tracking_uri=uri)


def test_missing_scenario_files_raise_file_not_found(tmp_path, uri):
    with pytest.raises(FileNotFoundError):
        export_checkpoints("clean_catch", str(tmp_path / "o"), scenarios_dir=str(tmp_path / "empty"),
                           tracking_uri=uri)


def test_committed_scenario_inputs_match_the_builder(tmp_path):
    spec = importlib.util.spec_from_file_location("build_scenarios", ROOT / "scenarios" / "build_scenarios.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.build(tmp_path)
    for name in SCENARIOS:
        for f in ("pose.csv", "access_log.jsonl", "scenario.json"):
            assert (tmp_path / name / f).read_bytes() == (ROOT / "scenarios" / name / f).read_bytes(), (name, f)


def test_committed_checkpoints_match_a_fresh_export(tmp_path):
    """Drift guard: the checkpoints/ folder in the repo is exactly what the pipeline produces now."""
    export_all(str(tmp_path / "fresh"), tracking_uri=(tmp_path / "mlruns").as_uri())
    for name in SCENARIOS:
        for f in FILES:
            committed = ROOT / "checkpoints" / name / f
            assert committed.read_bytes() == (tmp_path / "fresh" / name / f).read_bytes(), (name, f)


def test_report_caveats_state_the_calibration_and_chain_limits(tmp_path, uri):
    caveats = load(export(tmp_path, uri, "insider_breach"), "06_report.json")["caveats"]
    assert any("calibrated" in c and "synthetic" in c for c in caveats)
    assert any("final record" in c and "recomputes" in c for c in caveats)


def test_detect_doc_tolerates_a_synthetic_match_that_is_not_in_the_raw_log(tmp_path):
    """meta-tamper is injected by detect.py, so it has no line in the JSONL; enrichment must not KeyError."""
    from src.audit import generate_synthetic_access_log
    from src.report import DEFAULT_RULES_DIR, _detect_doc, _read_log
    log = tmp_path / "t.jsonl"
    generate_synthetic_access_log(str(log), 60, 5, breach_mode="audit_tamper")
    doc = _detect_doc("audit_tamper", log, _read_log(log), DEFAULT_RULES_DIR)
    synth = [m for m in doc["matches"] if m["synthetic"]]
    assert [m["event_id"] for m in synth] == ["meta-tamper"]
    assert doc["matches_by_rule"] == {"Audit Log Chain Integrity Failure": 1} and doc["verdict"] == "alert"


def test_audit_tamper_story(tmp_path, uri):
    d = export(tmp_path, uri, "audit_tamper")
    det = load(d, "05_detect.json")
    assert det["verdict"] == "alert"
    assert det["matches_by_rule"] == {"Audit Log Chain Integrity Failure": 1}
    assert det["incident"]["severity"] == "critical"
    assert det["incident"]["chain_status"]["valid"] is False
    chain = load(d, "04_audit.json")["hash_chain"]
    assert chain["valid"] is False and chain["broken_at_event_id"] == det["incident"]["chain_status"]["broken_at_event_id"]
    assert load(d, "06_report.json")["summary"]["incident_severity"] == "critical"


@pytest.mark.parametrize("name", SCENARIOS)
def test_incident_is_present_exactly_when_a_rule_matched(tmp_path, uri, name):
    d = export(tmp_path, uri, name)
    det = load(d, "05_detect.json")
    assert (det["incident"] is not None) == (det["n_matches"] > 0)
    rep = load(d, "06_report.json")
    assert rep["summary"]["incident_severity"] == (det["incident"]["severity"] if det["incident"] else None)


def test_insider_incident_in_the_checkpoint_names_mitre_and_actions(tmp_path, uri):
    inc = load(export(tmp_path, uri, "insider_breach"), "05_detect.json")["incident"]
    assert inc["severity"] == "high" and inc["affected_actor_ids"] == ["u-nurse-01"]
    assert {r["mitre_id"] for r in inc["rules"]} == {"T1078", "T1213"}
    assert inc["incident_id"].startswith("INC-") and inc["recommended_actions"]


def test_detect_doc_rules_are_sorted_by_title_then_id_regardless_of_load_order(tmp_path, monkeypatch):
    """Directory listing order differs between operating systems; the checkpoint must not."""
    import sigma.collection as sc
    from src.audit import generate_synthetic_access_log
    from src.report import DEFAULT_RULES_DIR, _detect_doc, _read_log
    log = tmp_path / "c.jsonl"
    generate_synthetic_access_log(str(log), 30, 1)
    real = sc.SigmaCollection.get_output_rules

    def reversed_rules(self):
        return list(reversed(list(real(self))))

    monkeypatch.setattr(sc.SigmaCollection, "get_output_rules", reversed_rules)
    rules = _detect_doc("x", log, _read_log(log), DEFAULT_RULES_DIR)["rules"]
    assert [(r["title"], r["id"]) for r in rules] == sorted((r["title"], r["id"]) for r in rules)


def test_every_exported_scenario_carries_a_checkpoint_and_the_audit_stage_reports_its_anchor(tmp_path, uri):
    d = export(tmp_path, uri, "clean_catch")
    cp = json.loads((d / "chain_checkpoint.json").read_text())
    assert cp["n_records"] == load(d, "04_audit.json")["n_events"] and cp["key_id"] == "dev-ec-p256-01"
    anchor = load(d, "04_audit.json")["anchor"]
    assert anchor["anchored"] is True and anchor["reason"] is None


def test_audit_tamper_is_anchored_but_the_chain_and_signatures_fail(tmp_path, uri):
    d = export(tmp_path, uri, "audit_tamper")
    audit = load(d, "04_audit.json")
    assert audit["anchor"]["anchored"] is True          # hashes as stored are untouched: the chain's job
    chain = audit["hash_chain"]
    assert chain["valid"] is False and chain["signatures_valid"] is False and chain["verified_count"] == 30
    incident = load(d, "05_detect.json")["incident"]
    assert incident["anchor_status"]["anchored"] is True and incident["chain_status"]["valid"] is False


# ---- Phase 5: correlation in the detect checkpoint -----------------------------------------------------------

CPS = ROOT / "checkpoints"
OLD_SCENARIOS = ("clean_catch", "adl_near_miss", "insider_breach", "audit_tamper", "log_truncation", "camera_freeze")


def test_only_kill_chain_has_correlated_incidents():
    for name in OLD_SCENARIOS:
        assert "correlated_incidents" not in load(CPS / name, "05_detect.json"), name
    assert "correlated_incidents" in load(CPS / "kill_chain", "05_detect.json")


def test_kill_chain_is_one_critical_incident_across_three_planes_in_time_order():
    det = load(CPS / "kill_chain", "05_detect.json")
    assert list(det)[list(det).index("incident") + 1] == "correlated_incidents"
    (inc,) = det["correlated_incidents"]
    assert inc["severity"] == "critical"
    stages = inc["chain_stages"]
    assert [s["plane"] for s in stages] == ["access", "sensor", "integrity"]
    stamps = [s["timestamp"] for s in stages]
    assert stamps == sorted(stamps)
    assert all((b - a).total_seconds() <= 300 for a, b in zip(map(_dt, stamps), map(_dt, stamps[1:])))
    assert {s["rule_title"] for s in stages} == {m["rule_title"] for m in det["matches"]}


def test_the_exported_synthetic_match_keeps_its_null_timestamp():
    det = load(CPS / "kill_chain", "05_detect.json")
    (syn,) = [m for m in det["matches"] if m["synthetic"]]
    assert syn["timestamp"] is None          # only the correlation step stamps a copy
    assert det["incident"]["severity"] == "critical"


def _dt(stamp):
    from datetime import datetime
    return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")
