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
ROLES = ("nurse", "physician", "virtual_sitter", "charge_nurse", "secops_admin")
ALLOWED_ACTIONS = ("view_alert", "view_pose", "break_glass")

# Ward ids are prefix-free on purpose: the off-ward Sigma rule uses
# `room_id|fieldref|startswith: assigned_ward`, and room ids look like "ICU-03".
WARDS = ("ICU", "CARD", "ORTHO", "NEURO")
ROOMS_PER_WARD = 12
BASE_DAY = datetime(2026, 1, 12, tzinfo=timezone.utc)   # a fixed Monday: no wall clock
CLINICAL_START_H, CLINICAL_END_H = 7, 19
BREACH_EVENTS = 35          # insider mode: 5 off-ward pose views + 30 alert pulls
BREACH_VIEWS, BREACH_PULLS = 5, 30
BULK_EXFIL_PULLS = 30       # bulk_exfil mode: 30 pose views on the insider's own ward in 150 s
BREAK_GLASS_REPEATS = 8     # break_glass mode: 8 overrides by one physician in 21 minutes
# Fewest events each mode needs so its pattern fits. audit_tamper edits the middle record of a clean log.
BREACH_MODES = ("none", "insider", "bulk_exfil", "break_glass", "audit_tamper")
BREACH_MIN_EVENTS = {"none": 0, "insider": BREACH_EVENTS, "bulk_exfil": BULK_EXFIL_PULLS,
                     "break_glass": BREAK_GLASS_REPEATS, "audit_tamper": 5}
_INJECTED = {"none": 0, "insider": BREACH_EVENTS, "bulk_exfil": BULK_EXFIL_PULLS,
             "break_glass": BREAK_GLASS_REPEATS, "audit_tamper": 0}
# Normal behaviour per role. Everyone views their own ward. Charge nurses also look at other wards
# (they are exempt from off_ward_access.yml). Physicians and charge nurses occasionally use break-glass.
CROSS_WARD_RATE = 0.25
BREAK_GLASS_RATE = 0.03
BREAK_GLASS_ROLES = ("physician", "charge_nurse")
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
    return [
        {"actor_id": f"u-{ROLES[i % len(ROLES)]}-{i + 1:02d}", "role": ROLES[i % len(ROLES)],
         "ward": WARDS[i % len(WARDS)]}
        for i in range(15)
    ]


def _room(rng, ward):
    return f"{ward}-{rng.randint(1, ROOMS_PER_WARD):02d}"


def generate_synthetic_access_log(log_path, n_events, seed, breach_mode="none") -> None:
    """Write a deterministic, hash-chained synthetic access log of exactly n_events events.

    Normal behaviour: clinicians view alerts and pose data for rooms on their own ward between
    07:00 and 19:00 UTC; charge nurses sometimes view other wards; physicians and charge nurses
    occasionally use break_glass. breach_mode (see BREACH_MODES) replaces the last events with an
    attack pattern: insider (off-ward browsing + bulk alert pull), bulk_exfil (a burst of pose
    views), break_glass (repeated overrides), or audit_tamper (one record edited after it was hashed).
    """
    if breach_mode not in BREACH_MODES:
        raise ValueError(f"unknown breach_mode {breach_mode!r}; expected one of {BREACH_MODES}")
    if n_events < 0:
        raise ValueError("n_events must be >= 0")
    if n_events < BREACH_MIN_EVENTS[breach_mode]:
        raise ValueError(f"breach_mode={breach_mode!r} needs n_events >= {BREACH_MIN_EVENTS[breach_mode]}")

    rng = random.Random(seed)
    actors = _actors()
    n_normal = n_events - _INJECTED[breach_mode]
    events = []

    for _ in range(n_normal):
        a = rng.choice(actors)
        seconds = rng.randrange(CLINICAL_START_H * 3600, CLINICAL_END_H * 3600)
        ward = a["ward"]
        if a["role"] == "charge_nurse" and rng.random() < CROSS_WARD_RATE:
            ward = rng.choice([w for w in WARDS if w != a["ward"]])
        room = _room(rng, ward)
        if a["role"] in BREAK_GLASS_ROLES and rng.random() < BREAK_GLASS_RATE:
            action = "break_glass"
        else:
            action = rng.choice(("view_alert", "view_pose"))
        resource = f"alert:{room}-{rng.randint(1000, 9999)}" if action == "view_alert" else f"pose:{room}"
        events.append((BASE_DAY + timedelta(seconds=seconds), a, room, action, resource))

    start = BASE_DAY + timedelta(hours=2, minutes=10)        # 02:10 UTC, outside clinical hours
    if breach_mode == "insider":
        insider = actors[0]                                  # a nurse on the ICU ward
        other = [w for w in WARDS if w != insider["ward"]]
        for i in range(BREACH_VIEWS):
            room = _room(rng, rng.choice(other))
            events.append((start + timedelta(minutes=4 * i), insider, room, "view_pose", f"pose:{room}"))
        pull_start = start + timedelta(minutes=30)
        for i in range(BREACH_PULLS):
            room = _room(rng, rng.choice(other))
            events.append((pull_start + timedelta(seconds=5 * i), insider, room, "view_alert",
                           f"alert:{room}-{rng.randint(1000, 9999)}"))
    elif breach_mode == "bulk_exfil":
        insider = actors[0]
        for i in range(BULK_EXFIL_PULLS):                    # on-ward rooms: only the bulk rule should fire
            room = _room(rng, insider["ward"])
            events.append((start + timedelta(seconds=5 * i), insider, room, "view_pose", f"pose:{room}"))
    elif breach_mode == "break_glass":
        insider = actors[1]                                  # a physician
        for i in range(BREAK_GLASS_REPEATS):
            room = _room(rng, insider["ward"])
            events.append((start + timedelta(minutes=3 * i), insider, room, "break_glass", f"pose:{room}"))

    events.sort(key=lambda e: e[0])
    prev = GENESIS_HASH
    tamper_at = len(events) // 2 if breach_mode == "audit_tamper" else None
    with open(Path(log_path), "w") as f:
        for i, (when, a, room, action, resource) in enumerate(events):
            event_id = str(uuid.UUID(int=rng.getrandbits(128), version=4))
            record = _build_record(prev, event_id, _iso(when), a["actor_id"], a["role"], a["ward"],
                                   room, action, resource)
            prev = record["record_hash"]
            if i == tamper_at:
                record["actor_id"] = "u-forged-00"           # edited after hashing: the chain now fails here
            f.write(json.dumps(record) + "\n")
