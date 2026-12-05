"""Stage 4 (audit): every access to alerts or pose data is logged as one JSONL record.

The log records WHO touched WHAT and WHEN. The only resources are alerts and
pose data; raw video does not exist in this system and is refused here too.

Every record is hash-chained: `record_hash = SHA-256(prev_hash + canonical_json)` where
canonical_json covers every field except `prev_hash` and `record_hash`, and the first record's
`prev_hash` is GENESIS_HASH ("0" * 64). `verify_audit_chain` detects casual edits, interior
deletions and reordering. It cannot stop someone with write access recomputing the chain, and
it cannot see deletion of the final record without an external anchor (docs/THREAT_MODEL.md).
Appends assume a single writer.

All data produced by the generator is fabricated: synthetic actors, wards and rooms.
"""
import hashlib
import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

KEYS = ("event_id", "timestamp", "actor_id", "role", "assigned_ward",
        "room_id", "action", "resource", "incident_id", "prev_hash", "record_hash")
GENESIS_HASH = "0" * 64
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


def _canonical_json(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _record_hash(record: dict, prev_hash: str) -> str:
    payload = {k: v for k, v in record.items() if k not in ("prev_hash", "record_hash")}
    return hashlib.sha256((prev_hash + _canonical_json(payload)).encode("utf-8")).hexdigest()


def _build_record(prev_hash, event_id, timestamp, actor_id, role, assigned_ward, room_id, action,
                  resource, incident_id=None) -> dict:
    """The one place a log record is constructed and chained (logger and generator both use it)."""
    record = {
        "event_id": event_id,
        "timestamp": timestamp,
        "actor_id": actor_id,
        "role": role,
        "assigned_ward": assigned_ward,
        "room_id": room_id,
        "action": action,
        "resource": resource,
        "incident_id": incident_id,
    }
    record["prev_hash"] = prev_hash
    record["record_hash"] = _record_hash(record, prev_hash)
    return record


def _tail_hash(path: Path) -> str:
    """record_hash of the last record in the file, or GENESIS_HASH for a missing or empty file."""
    if not path.exists():
        return GENESIS_HASH
    last = None
    for line in path.read_text().splitlines():
        if line.strip():
            last = line
    if last is None:
        return GENESIS_HASH
    try:
        tail = json.loads(last)["record_hash"]
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError(f"{path}: last record is not hash-chained; refusing to extend a broken chain") from exc
    if not isinstance(tail, str) or not tail:
        raise ValueError(f"{path}: last record has no record_hash; refusing to extend a broken chain")
    return tail


def log_access_event(log_path, event_id, actor_id, role, assigned_ward, room_id, action, resource,
                     timestamp=None, incident_id=None) -> None:
    """Append one hash-chained access event to a JSONL file.

    The timestamp is the current UTC time unless one is given (the synthetic generator
    and the tests pass fixed times so their output is reproducible). `incident_id` is
    always written, as null unless given.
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
    path = Path(log_path)
    record = _build_record(_tail_hash(path), event_id, timestamp, actor_id, role, assigned_ward,
                           room_id, action, resource, incident_id)
    with open(path, "a") as f:
        f.write(json.dumps(record) + "\n")


def verify_audit_chain(log_path: str) -> dict:
    """Check every record's hash and its link to the previous record.

    Returns {"valid", "verified_count", "broken_at_event_id"}. The first record that fails
    stops the walk: verified_count is the number of records before it and broken_at_event_id
    is its event_id. A record missing record_hash, or with a null prev_hash (a legacy
    un-chained record), fails closed. An empty file is valid. A line that is not a JSON
    object raises ValueError naming its 1-based line number.
    """
    path = Path(log_path)
    if not path.is_file():
        raise FileNotFoundError(f"Access log not found: {path}")
    expected_prev = GENESIS_HASH
    verified = 0
    with open(path) as f:
        for line_no, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError as exc:
                raise ValueError(f"{path}: line {line_no}: unreadable event ({exc})") from exc
            if not isinstance(record, dict):
                raise ValueError(f"{path}: line {line_no}: unreadable event (not a JSON object)")
            stored_prev, stored_hash = record.get("prev_hash"), record.get("record_hash")
            ok = (
                isinstance(stored_prev, str) and isinstance(stored_hash, str)
                and stored_prev == expected_prev
                and stored_hash == _record_hash(record, stored_prev)
            )
            if not ok:
                return {"valid": False, "verified_count": verified,
                        "broken_at_event_id": record.get("event_id")}
            expected_prev = stored_hash
            verified += 1
    return {"valid": True, "verified_count": verified, "broken_at_event_id": None}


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
    prev = GENESIS_HASH
    with open(Path(log_path), "w") as f:
        for when, a, room, action, resource in events:
            event_id = str(uuid.UUID(int=rng.getrandbits(128), version=4))
            record = _build_record(prev, event_id, _iso(when), a["actor_id"], a["role"], a["ward"],
                                   room, action, resource)
            prev = record["record_hash"]
            f.write(json.dumps(record) + "\n")
