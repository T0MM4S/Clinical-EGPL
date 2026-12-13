"""Stage 6 (report): run the real pipeline on a scenario and export one JSON checkpoint per stage.

    python -m src.report [scenario ...] [--out DIR]     # default: all three, into ./checkpoints

Writes <out>/<scenario>/01_extract.json ... 06_report.json. Every number comes from calling
the real stages (classify_fall, evaluate_run, run_sigma_rules); this module only reads,
calls and serialises. All scenario inputs are fabricated (see scenarios/build_scenarios.py).
"""
import argparse
import json
from collections import Counter
from pathlib import Path

import pandas as pd
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule

from src import classify as classify_mod
from src.anchor import CHECKPOINT_NAME, verify_chain_checkpoint, write_chain_checkpoint
from src.audit import GENESIS_HASH, verify_audit_chain
from src.classify import classify_fall
from src.detect import run_sigma_rules
from src.evaluate import EXPERIMENT_NAME, evaluate_run
from src.extract import key_frames, sensor_flags
from src.investigate import build_incident, build_incident_from_group, correlate_incidents
from src.rule_catalog import load_catalog

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = ("clean_catch", "adl_near_miss", "insider_breach", "audit_tamper", "log_truncation", "camera_freeze",
             "kill_chain")
DEFAULT_SCENARIOS_DIR = ROOT / "scenarios"
DEFAULT_RULES_DIR = ROOT / "detection-rules"

CAVEATS = [
    "All data is synthetic: stick-figure pose fixtures and fabricated access logs. Nothing here was "
    "measured on real people, real video or real patients.",
    "Each scenario evaluates one clip. That illustrates the pipeline stage; it is not a detector accuracy claim.",
    "false_alarms_per_hour is false alarms per hour of the footage supplied. It is not a clinical "
    "per-patient-day rate.",
    "The Sigma rules are tested on logs this lab generated itself. That shows the rule logic works, "
    "not real-world coverage.",
    "The bulk-exfiltration rule counts alert and pose views together with a threshold calibrated on this "
    "lab's own synthetic traffic; a slow pull that stays under the threshold would not be caught.",
    "The audit chain detects edited, reordered or interior-deleted records, and its ECDSA signatures stop a "
    "rewrite that recomputes the hashes. The signing key is a committed INSECURE development key, so the "
    "signatures show integrity only against parties without key access. The chain alone cannot see deletion "
    "of the final records; only the signed external checkpoint can.",
    "This is a demonstration of method, not an assessment of any company's systems.",
]


def _write(path: Path, doc: dict) -> None:
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def _thresholds() -> dict:
    names = ("MIN_VISIBILITY", "DROP_VELOCITY", "VELOCITY_SPAN_S", "HORIZONTAL_ANGLE_DEG",
             "GROUND_TIME_S", "DROP_BEFORE_S", "DROP_AFTER_S")
    return {n.lower(): getattr(classify_mod, n) for n in names}


def _extract_doc(name, pose_csv: Path, fps: float, source: str) -> dict:
    df = pd.read_csv(pose_csv)
    frames = key_frames(pose_csv)
    n_frames = int(df["frame_idx"].nunique())
    return {
        "stage": "extract", "scenario": name, "data_source": source,
        "n_frames": n_frames, "n_landmarks_per_frame": int(df.groupby("frame_idx").size().max()),
        "fps": fps, "duration_s": n_frames / fps,
        "mean_visibility": round(float(df["visibility"].mean()), 4),
        "raw_frames_persisted": 0,
        "privacy_note": "Only landmark coordinates are kept. Every video frame is discarded right after "
                        "pose extraction; no image is ever written.",
        "sensor_flags": sensor_flags(frames),
        "frames": frames,
    }


def _classify_doc(name, pose_csv: Path, fps: float):
    results = classify_fall(str(pose_csv), fps)
    fall_frames = [r for r in results if r["is_fall"]]
    first = fall_frames[0] if fall_frames else None
    doc = {
        "stage": "classify", "scenario": name, "method": "rule-based (hip-drop velocity + torso lying time)",
        "thresholds": _thresholds(),
        "decision": "fall" if first else "no_fall",
        "first_fall_frame": first["frame_idx"] if first else None,
        "first_fall_time_s": first["timestamp_s"] if first else None,
        "peak_score": max((r["score"] for r in results), default=0.0),
        "frames": results,
    }
    return doc, bool(first)


def _evaluate_doc(name, meta, predicted, duration_s, tracking_uri) -> dict:
    gt = bool(meta["ground_truth_fall"])
    params = {"scenario": name, "data_source": meta["data_source"], **_thresholds()}
    result = evaluate_run({name: predicted}, {name: gt}, duration_s, name, params, tracking_uri=tracking_uri)
    result.pop("mlflow_run_id", None)   # random per run; keeping it would break reproducible exports
    result.update({
        "stage": "evaluate", "scenario": name,
        "ground_truth_fall": gt, "predicted_fall": predicted,
        "mlflow_experiment": EXPERIMENT_NAME,
        "caveat": "One synthetic clip. Rates that need both classes are null. This illustrates the "
                  "evaluation stage; it is not a measured accuracy.",
    })
    return result


def _read_log(path: Path) -> list:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _audit_doc(name, events: list, chain_status: dict, anchor_status: dict | None = None) -> dict:
    stamps = sorted(e["timestamp"] for e in events)
    return {
        "stage": "audit", "scenario": name,
        "n_events": len(events),
        "by_action": dict(Counter(e["action"] for e in events)),
        "n_actors": len({e["actor_id"] for e in events}),
        "first_timestamp": stamps[0] if stamps else None,
        "last_timestamp": stamps[-1] if stamps else None,
        "raw_video_resources": sum("video" in e["resource"].lower() for e in events),
        "hash_chain": {"algorithm": "sha256", "genesis": GENESIS_HASH, **chain_status},
        "anchor": anchor_status,
        "events": events,
    }


def _synthetic_stamp(events: list, chain_status: dict | None, anchor_status: dict | None):
    """Timestamp for the synthetic integrity match, so it can be placed in a chain. A chain or signature failure
    takes the timestamp of the first bad record; an anchor failure takes the last record still in the log.
    Returns None when nothing can place it."""
    by_id = {}
    for e in events:
        by_id.setdefault(e["event_id"], e)
    for key in ("broken_at_event_id", "first_bad_signature_event_id"):
        found = by_id.get((chain_status or {}).get(key))
        if found:
            return found["timestamp"]
    if anchor_status is not None and not anchor_status.get("anchored", True) and events:
        return events[-1]["timestamp"]
    return None


def _correlated_incidents(raw: list, events: list, chain_status, anchor_status) -> list:
    """One incident per correlated group that spans two or more planes (single-plane groups stay covered by the
    scenario's `incident`). Works on copies: the synthetic match is stamped here, not in the exported matches."""
    catalog = load_catalog()
    stamp = _synthetic_stamp(events, chain_status, anchor_status)
    known = {e["event_id"] for e in events}
    placed = [{**m, "timestamp": stamp} if m["event_id"] not in known else m for m in raw]
    out = []
    for group in correlate_incidents(placed, events):
        if len({catalog[m["rule_title"]]["plane"] for m in group}) >= 2:
            out.append(build_incident_from_group(group, events, catalog, chain_status, anchor_status))
    return out


def _detect_doc(name, log_path: Path, events: list, rules_dir: Path, chain_status: dict | None = None,
                anchor_status: dict | None = None, checkpoint_path=None) -> dict:
    by_id = {}
    for e in events:
        by_id.setdefault(e["event_id"], e)       # first occurrence enriches; detect reports every duplicate
    raw = run_sigma_rules(str(log_path), str(rules_dir), checkpoint_path)
    matches = []
    for m in raw:
        e = by_id.get(m["event_id"])
        if e is None:       # synthetic event (e.g. meta-tamper): not a line in the raw log
            matches.append({**m, "synthetic": True, "timestamp": None, "actor_id": None,
                            "assigned_ward": None, "room_id": None, "action": None})
        else:
            matches.append({**m, "synthetic": False, "timestamp": e["timestamp"], "actor_id": e["actor_id"],
                            "assigned_ward": e["assigned_ward"], "room_id": e["room_id"], "action": e["action"]})
    rules = [
        {
            "title": r.title, "id": str(r.id),
            "type": "correlation" if isinstance(r, SigmaCorrelationRule) else "detection",
            "level": r.level.name.lower() if r.level else None,
            "description": " ".join((r.description or "").split()),
        }
        for r in SigmaCollection.load_ruleset([rules_dir]).get_output_rules()
    ]
    rules.sort(key=lambda r: (r["title"], r["id"]))     # file listing order differs per OS; the output must not
    doc = {
        "stage": "detect", "scenario": name, "engine": "pySigma SigmaMatcher",
        "rules": rules,
        "n_matches": len(matches),
        "matches_by_rule": dict(Counter(m["rule_title"] for m in matches)),
        "verdict": "alert" if matches else "clear",
        "incident": build_incident(raw, events, chain_status, anchor_status),
        "matches": matches,
    }
    correlated = _correlated_incidents(raw, events, chain_status, anchor_status)
    if correlated:                  # additive: scenarios with no cross-plane chain keep their exact Phase 4 output
        out = {}
        for k, v in doc.items():
            out[k] = v
            if k == "incident":
                out["correlated_incidents"] = correlated
        doc = out
    return doc


def _report_doc(name, meta, classify_doc, evaluate_doc, audit_doc, detect_doc) -> dict:
    fall = (f"Fall flagged at {classify_doc['first_fall_time_s']:.1f} s"
            if classify_doc["decision"] == "fall" else "No fall flagged")
    if detect_doc["n_matches"]:
        parts = ", ".join(f"{t} x{n}" for t, n in detect_doc["matches_by_rule"].items())
        sec = f"{detect_doc['n_matches']} security rule matches ({parts})"
    else:
        sec = "no security rule matches"
    return {
        "stage": "report", "scenario": name,
        "title": meta["title"], "description": meta["description"],
        "headline": f"{fall}; {sec}.",
        "summary": {
            "fall_decision": classify_doc["decision"],
            "ground_truth_fall": evaluate_doc["ground_truth_fall"],
            "access_events": audit_doc["n_events"],
            "security_verdict": detect_doc["verdict"],
            "security_matches": detect_doc["n_matches"],
            "incident_severity": detect_doc["incident"]["severity"] if detect_doc["incident"] else None,
            "raw_frames_persisted": 0,
        },
        "caveats": CAVEATS,
        "reproduce": ["pip install -r requirements.txt", "pytest -v", "python -m src.report"],
    }


def export_checkpoints(scenario_name: str, output_dir: str, scenarios_dir=None, rules_dir=None,
                       tracking_uri=None) -> None:
    """Run the pipeline on one scenario and write 01_extract.json .. 06_report.json."""
    if scenario_name not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario_name!r}; expected one of {SCENARIOS}")
    src_dir = Path(scenarios_dir or DEFAULT_SCENARIOS_DIR) / scenario_name
    rules_dir = Path(rules_dir or DEFAULT_RULES_DIR)
    paths = {k: src_dir / f for k, f in (("meta", "scenario.json"), ("pose", "pose.csv"),
                                         ("log", "access_log.jsonl"))}
    for p in paths.values():
        if not p.is_file():
            raise FileNotFoundError(f"scenario input missing: {p}")

    meta = json.loads(paths["meta"].read_text(encoding="utf-8"))
    fps = float(meta["fps"])
    extract = _extract_doc(scenario_name, paths["pose"], fps, meta["data_source"])
    classify_doc, predicted = _classify_doc(scenario_name, paths["pose"], fps)
    evaluate_doc = _evaluate_doc(scenario_name, meta, predicted, extract["duration_s"], tracking_uri)
    events = _read_log(paths["log"])
    chain_status = verify_audit_chain(str(paths["log"]))
    out = Path(output_dir) / scenario_name
    out.mkdir(parents=True, exist_ok=True)
    # A scenario may ship the checkpoint it took from the log BEFORE the log was damaged (log_truncation);
    # otherwise the checkpoint is taken from the log as it is.
    shipped = src_dir / CHECKPOINT_NAME
    if shipped.is_file():
        (out / CHECKPOINT_NAME).write_bytes(shipped.read_bytes())
    else:
        write_chain_checkpoint(str(paths["log"]), str(out))
    anchor_status = verify_chain_checkpoint(str(paths["log"]), str(out / CHECKPOINT_NAME))
    audit_doc = _audit_doc(scenario_name, events, chain_status, anchor_status)
    detect_doc = _detect_doc(scenario_name, paths["log"], events, rules_dir, chain_status, anchor_status,
                             out / CHECKPOINT_NAME)
    report = _report_doc(scenario_name, meta, classify_doc, evaluate_doc, audit_doc, detect_doc)

    for fname, doc in (("01_extract.json", extract), ("02_classify.json", classify_doc),
                       ("03_evaluate.json", evaluate_doc), ("04_audit.json", audit_doc),
                       ("05_detect.json", detect_doc), ("06_report.json", report)):
        _write(out / fname, doc)


def export_all(output_dir: str, **kwargs) -> None:
    for name in SCENARIOS:
        export_checkpoints(name, output_dir, **kwargs)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Export pipeline checkpoints for the demo scenarios.")
    parser.add_argument("scenarios", nargs="*", default=list(SCENARIOS))
    parser.add_argument("--out", default="checkpoints")
    args = parser.parse_args(argv)
    for name in args.scenarios:
        export_checkpoints(name, args.out)
        print(f"exported {name} -> {Path(args.out) / name}")


if __name__ == "__main__":
    main()
