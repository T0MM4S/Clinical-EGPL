"""Regenerate the six scenario inputs under scenarios/<name>/ (all fabricated, deterministic).

    python scenarios/build_scenarios.py            # rewrites scenarios/ in place

Each scenario folder holds: scenario.json (the story), pose.csv (synthetic stick-figure
landmarks in the extract schema) and access_log.jsonl (synthetic access events).
"""
import json
import random
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

import make_pose_fixture as fx  # noqa: E402
from src.anchor import write_chain_checkpoint  # noqa: E402
from src.audit import (BASE_DAY, EDGE_ACTOR, EDGE_ROLE, SYSTEM_ROOM, SYSTEM_WARD,  # noqa: E402
                       generate_synthetic_access_log, log_access_event)
from src.extract import key_frames, sensor_flags  # noqa: E402

FPS = 10
JITTER = 0.002          # a live camera never repeats a frame exactly; the fixtures' hold() segments do
TRUNCATED_TAIL = 8      # records deleted from the end of log_truncation's log


def live(frames, seed):
    """Add small deterministic noise to a fixture so it looks like a live feed, not a repeated frame.

    The fixtures hold a pose with exactly identical coordinates, which is precisely what the camera-freeze
    detector flags. Real footage never does that, so every scenario that is NOT meant to show a frozen feed
    passes through here."""
    rng = random.Random(seed)
    out = []
    for fr in frames:
        j = lambda: rng.uniform(-JITTER, JITTER)  # noqa: E731
        out.append({"hip": (fr["hip"][0] + j(), fr["hip"][1] + j()),
                    "shoulder": (fr["shoulder"][0] + j(), fr["shoulder"][1] + j()), "vis": fr["vis"]})
    return out


def frozen_feed_pose():
    """A standing person whose feed repeats one frame three times, with live frames in between.
    The fall that follows is never seen: the pose data shows only a person standing."""
    stand = fx.hold(1, fx.STAND)[0]
    still = [dict(stand) for _ in range(16)]                       # exactly identical frames: a frozen feed
    return live(fx.hold(8, fx.STAND), 31) + still + live(fx.hold(4, fx.STAND), 32) + still \
        + live(fx.hold(4, fx.STAND), 33) + still + live(fx.hold(4, fx.STAND), 34)

SCENARIOS = {
    "clean_catch": {
        "title": "A fall, caught",
        "description": "A person drops quickly and stays on the floor. The detector raises an alert "
                       "and an on-ward nurse views it. Normal access traffic raises no security rule.",
        "ground_truth_fall": True,
        "pose": lambda: live(fx.fall(fps=FPS), 1),
        "log": {"n_events": 60, "seed": 11, "breach_mode": "none", "alert_views": True},
    },
    "adl_near_miss": {
        "title": "A near-miss that is correctly ignored",
        "description": "A person sits down on the floor. The hips drop as fast as in a fall, but the "
                       "torso stays upright, so the lying-down condition never holds and no alert is raised.",
        "ground_truth_fall": False,
        "pose": lambda: live(fx.quick_sit(fps=FPS), 2),
        "log": {"n_events": 60, "seed": 12, "breach_mode": "none", "alert_views": False},
    },
    "insider_breach": {
        "title": "An insider pulls alerts they should not see",
        "description": "The same fall alert exists in the system. Later one nurse browses rooms on other "
                       "wards and pulls 30 alerts in 150 seconds. Two Sigma rules catch it.",
        "ground_truth_fall": True,
        "pose": lambda: live(fx.fall(fps=FPS), 3),
        "log": {"n_events": 200, "seed": 42, "breach_mode": "insider", "alert_views": False},
    },
    "audit_tamper": {
        "title": "The audit log is edited after the fact",
        "description": "The same fall is detected, but one record in the access log was changed after it "
                       "was written. The hash chain no longer verifies, so a critical rule fires. This is "
                       "tamper evidence for edits and interior deletions, not tamper proof.",
        "ground_truth_fall": True,
        "pose": lambda: live(fx.fall(fps=FPS), 4),
        "log": {"n_events": 60, "seed": 13, "breach_mode": "audit_tamper", "alert_views": False},
    },
    "log_truncation": {
        "title": "The last records of the audit log are deleted",
        "description": "The same fall is detected. Afterwards the final 8 records of the access log are "
                       "deleted. The remaining records still chain, still carry valid signatures and still "
                       "count 1, 2, 3 in order, so the chain alone sees nothing wrong. The signed external "
                       "checkpoint taken earlier no longer matches, and a heartbeat is missing.",
        "ground_truth_fall": True,
        "pose": lambda: live(fx.fall(fps=FPS), 5),
        "log": {"n_events": 60, "seed": 14, "breach_mode": "none", "alert_views": False,
                "truncate_tail": TRUNCATED_TAIL},
    },
    "camera_freeze": {
        "title": "The camera feed freezes",
        "description": "Three times the camera repeats one frame for about 1.6 seconds. The pose data shows "
                       "only a person standing, so a fall in the room would go unseen. The edge sensor "
                       "writes each frozen episode to the audit log and a Sigma rule fires on the repeats. "
                       "Only an exactly repeated frame is caught, not a replay that keeps its recorded jitter.",
        "ground_truth_fall": True,
        "pose": frozen_feed_pose,
        "log": {"n_events": 60, "seed": 15, "breach_mode": "none", "alert_views": False, "sensor_events": True},
    },
}


def sensor_event_rows(pose_csv):
    """(event_id, action, resource, timestamp) for every anomaly sensor_flags() finds in a pose CSV.

    Detection runs at extract time on the same 4-decimal frame summary the 01_extract checkpoint stores;
    the access log then carries the evidence inside the signed hash chain."""
    flags = sensor_flags(key_frames(pose_csv))
    rows = []
    for kind in ("camera_freeze", "visibility_collapse"):
        for n, ep in enumerate(flags[kind], start=1):
            when = BASE_DAY + timedelta(hours=9, seconds=ep["start_frame"] / FPS)
            rows.append((f"evt-sensor-{kind}-{n:02d}", kind, f"frames:{ep['start_frame']}-{ep['end_frame']}", when))
    return rows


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
        if cfg.get("sensor_events"):
            for event_id, action, resource, when in sensor_event_rows(d / "pose.csv"):
                log_access_event(str(log), event_id, EDGE_ACTOR, EDGE_ROLE, SYSTEM_WARD, SYSTEM_ROOM, action,
                                 resource, timestamp=when)
        if cfg.get("truncate_tail"):
            # The log is built whole, a signed checkpoint is taken from the INTACT log, and only then are the
            # last records deleted. That order is the point: a checkpoint is written while the log is still
            # good (and kept where the log's writer cannot edit it), so it can later prove records vanished.
            # What remains is a perfectly valid chain with contiguous seq and good signatures, which is why
            # verify_audit_chain alone reports valid=True here. Only the checkpoint catches the deletion.
            write_chain_checkpoint(str(log), str(d))
            kept = log.read_text(encoding="utf-8").splitlines()[:-cfg["truncate_tail"]]
            log.write_text("".join(line + "\n" for line in kept), encoding="utf-8")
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
