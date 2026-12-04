"""Stage 4 (audit): every access to alerts or pose data is logged as one JSONL record.

The log records WHO touched WHAT and WHEN. The only resources are alerts and
pose data; raw video does not exist in this system and is refused here too.
`prev_hash` is a placeholder (always null) reserved for SHA-256 hash chaining in Phase 2.

All data produced by the generator is fabricated: synthetic actors, wards and rooms.
"""
import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

KEYS = ("event_id", "timestamp", "actor_id", "role", "assigned_ward",
        "room_id", "action", "resource", "prev_hash")
ALLOWED_ACTIONS = ("view_alert", "view_pose")

# Ward ids are prefix-free on purpose: the off-ward Sigma rule uses
# `room_id|fieldref|startswith: assigned_ward`, and room ids look like "ICU-03".
WARDS = ("ICU", "CARD", "ORTHO", "NEURO")
ROOMS_PER_WARD = 12
BASE_DAY = datetime(2026, 1, 12, tzinfo=timezone.utc)   # a fixed Monday: no wall clock
CLINICAL_START_H, CLINICAL_END_H = 7, 19
BREACH_EVENTS = 35          # 5 off-ward pose views + 30 alert pulls
BREACH_VIEWS, BREACH_PULLS = 5, 30
_VIDEO_MARKERS = ("video", ".mp4", ".avi", ".mov", ".mkv")


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_resource(resource: str) -> None:
    low = resource.lower()
    if any(m in low for m in _VIDEO_MARKERS):
        raise ValueError(f"raw video is never an auditable resource: {resource!r}")


def log_access_event(log_path, event_id, actor_id, role, assigned_ward, room_id, action, resource,
                     timestamp=None) -> None:
    """Append one access event to a JSONL file.

    The timestamp is the current UTC time unless one is given (the synthetic generator
    and the tests pass fixed times so their output is reproducible).
    """
    if not isinstance(event_id, str) or not event_id.strip():
        raise ValueError("event_id is required and must be a non-empty string")
    if action not in ALLOWED_ACTIONS:
        raise ValueError(f"unknown action {action!r}; allowed: {ALLOWED_ACTIONS}")
    _check_resource(resource)
    if timestamp is None:
        timestamp = datetime.now(timezone.utc)
    if isinstance(timestamp, datetime):
        timestamp = _iso(timestamp)
    record = {
        "event_id": event_id,
        "timestamp": timestamp,
        "actor_id": actor_id,
        "role": role,
        "assigned_ward": assigned_ward,
        "room_id": room_id,
        "action": action,
        "resource": resource,
        "prev_hash": None,
    }
    with open(log_path, "a") as f:
        f.write(json.dumps(record) + "\n")


def _actors():
    roles = ("nurse", "physician", "virtual_sitter")
    return [
        {"actor_id": f"u-{roles[i % 3]}-{i + 1:02d}", "role": roles[i % 3], "ward": WARDS[i % len(WARDS)]}
        for i in range(12)
    ]


def generate_synthetic_access_log(log_path, n_events, seed, breach=False) -> None:
    """Write a deterministic synthetic access log of exactly n_events events.

    Normal behaviour: clinicians view alerts and pose data for rooms on their own
    ward, between 07:00 and 19:00 UTC. With breach=True the last BREACH_EVENTS
    events are replaced by one insider's off-ward browsing and a bulk alert pull.
    """
    if n_events < 0:
        raise ValueError("n_events must be >= 0")
    if breach and n_events < BREACH_EVENTS:
        raise ValueError(f"breach=True needs n_events >= {BREACH_EVENTS}")

    rng = random.Random(seed)
    actors = _actors()
    n_normal = n_events - (BREACH_EVENTS if breach else 0)
    events = []

    for _ in range(n_normal):
        a = rng.choice(actors)
        seconds = rng.randrange(CLINICAL_START_H * 3600, CLINICAL_END_H * 3600)
        room = f"{a['ward']}-{rng.randint(1, ROOMS_PER_WARD):02d}"
        action = rng.choice(ALLOWED_ACTIONS)
        resource = f"alert:{room}-{rng.randint(1000, 9999)}" if action == "view_alert" else f"pose:{room}"
        events.append((BASE_DAY + timedelta(seconds=seconds), a, room, action, resource))

    if breach:
        insider = actors[0]                                  # a nurse on the ICU ward
        other = [w for w in WARDS if w != insider["ward"]]
        start = BASE_DAY + timedelta(hours=2, minutes=10)    # 02:10 UTC, outside clinical hours
        for i in range(BREACH_VIEWS):
            room = f"{rng.choice(other)}-{rng.randint(1, ROOMS_PER_WARD):02d}"
            events.append((start + timedelta(minutes=4 * i), insider, room, "view_pose", f"pose:{room}"))
        pull_start = start + timedelta(minutes=30)
        for i in range(BREACH_PULLS):
            room = f"{rng.choice(other)}-{rng.randint(1, ROOMS_PER_WARD):02d}"
            events.append((pull_start + timedelta(seconds=5 * i), insider, room, "view_alert",
                           f"alert:{room}-{rng.randint(1000, 9999)}"))

    events.sort(key=lambda e: e[0])
    path = Path(log_path)
    with open(path, "w") as f:
        for i, (when, a, room, action, resource) in enumerate(events):
            record = {
                "event_id": str(uuid.UUID(int=rng.getrandbits(128), version=4)),
                "timestamp": _iso(when),
                "actor_id": a["actor_id"],
                "role": a["role"],
                "assigned_ward": a["ward"],
                "room_id": room,
                "action": action,
                "resource": resource,
                "prev_hash": None,
            }
            f.write(json.dumps(record) + "\n")
