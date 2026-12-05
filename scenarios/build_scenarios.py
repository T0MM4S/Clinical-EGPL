"""Regenerate the four scenario inputs under scenarios/<name>/ (all fabricated, deterministic).

    python scenarios/build_scenarios.py            # rewrites scenarios/ in place

Each scenario folder holds: scenario.json (the story), pose.csv (synthetic stick-figure
landmarks in the extract schema) and access_log.jsonl (synthetic access events).
"""
import json
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

import make_pose_fixture as fx  # noqa: E402
from src.audit import BASE_DAY, generate_synthetic_access_log, log_access_event  # noqa: E402

FPS = 10

SCENARIOS = {
    "clean_catch": {
        "title": "A fall, caught",
        "description": "A person drops quickly and stays on the floor. The detector raises an alert "
                       "and an on-ward nurse views it. Normal access traffic raises no security rule.",
        "ground_truth_fall": True,
        "pose": lambda: fx.fall(fps=FPS),
        "log": {"n_events": 60, "seed": 11, "breach_mode": "none", "alert_views": True},
    },
    "adl_near_miss": {
        "title": "A near-miss that is correctly ignored",
        "description": "A person sits down on the floor. The hips drop as fast as in a fall, but the "
                       "torso stays upright, so the lying-down condition never holds and no alert is raised.",
        "ground_truth_fall": False,
        "pose": lambda: fx.quick_sit(fps=FPS),
        "log": {"n_events": 60, "seed": 12, "breach_mode": "none", "alert_views": False},
    },
    "insider_breach": {
        "title": "An insider pulls alerts they should not see",
        "description": "The same fall alert exists in the system. Later one nurse browses rooms on other "
                       "wards and pulls 30 alerts in 150 seconds. Two Sigma rules catch it.",
        "ground_truth_fall": True,
        "pose": lambda: fx.fall(fps=FPS),
        "log": {"n_events": 200, "seed": 42, "breach_mode": "insider", "alert_views": False},
    },
    "audit_tamper": {
        "title": "The audit log is edited after the fact",
        "description": "The same fall is detected, but one record in the access log was changed after it "
                       "was written. The hash chain no longer verifies, so a critical rule fires. This is "
                       "tamper evidence for edits and interior deletions, not tamper proof.",
        "ground_truth_fall": True,
        "pose": lambda: fx.fall(fps=FPS),
        "log": {"n_events": 60, "seed": 13, "breach_mode": "audit_tamper", "alert_views": False},
    },
}


def build(out_dir) -> None:
    out_dir = Path(out_dir)
    for name, spec in SCENARIOS.items():
        d = out_dir / name
        d.mkdir(parents=True, exist_ok=True)
        fx.write_pose_csv(d / "pose.csv", spec["pose"]())
        log = d / "access_log.jsonl"
        cfg = spec["log"]
        generate_synthetic_access_log(str(log), cfg["n_events"], cfg["seed"], breach_mode=cfg["breach_mode"])
        if cfg["alert_views"]:
            when = BASE_DAY + timedelta(hours=9, seconds=20)
            for i, action in enumerate(("view_alert", "view_pose")):
                resource = "alert:ICU-03-fall-0001" if action == "view_alert" else "pose:ICU-03"
                log_access_event(str(log), f"evt-alert-view-{i + 1:03d}", "u-nurse-01", "nurse", "ICU", "ICU-03", action, resource, timestamp=when + timedelta(seconds=4 * i))
        meta = {
            "name": name,
            "title": spec["title"],
            "description": spec["description"],
            "ground_truth_fall": spec["ground_truth_fall"],
            "fps": FPS,
            "data_source": "synthetic_pose_fixture",
        }
        (d / "scenario.json").write_text(json.dumps(meta, indent=2) + "\n")


if __name__ == "__main__":
    build(ROOT / "scenarios")
    print("scenarios written to", ROOT / "scenarios")
