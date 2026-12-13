"""Stage 4 (audit): every access to alerts or pose data is logged as one JSONL record.

The log records WHO touched WHAT and WHEN. The only resources are alerts and
pose data; raw video does not exist in this system and is refused here too.

Every record is hash-chained: `record_hash = SHA-256(prev_hash + canonical_json)` where
canonical_json covers every field except `prev_hash`, `record_hash` and `signature`, and the first
record's `prev_hash` is GENESIS_HASH ("0" * 64). Each record also carries a 1-based integer `seq`, a
`key_id`, and an ECDSA P-256 `signature` over the hex string of its record_hash (src/signing.py).

`verify_audit_chain` detects casual edits, interior deletions and reordering (hash chain), forged or
missing signatures (an attacker who recomputes every hash cannot sign), and interior sequence gaps. It
signs and verifies with the committed INSECURE development key, so signatures only show integrity
against parties without key access. It still cannot see deletion of the TAIL: the surviving records
stay contiguous and correctly signed. Only the signed external checkpoint (src/anchor.py) catches that.
Appends assume a single writer.

All data produced by the generator is fabricated: synthetic actors, wards and rooms.
"""
import hashlib
import json
import random
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.signing import get_dev_signer, message_for_hash

KEYS = ("event_id", "seq", "timestamp", "actor_id", "role", "assigned_ward",
        "room_id", "action", "resource", "incident_id", "key_id", "prev_hash", "record_hash", "signature")
MAX_SAFE_INTEGER = 2**53 - 1                               # JavaScript's Number.MAX_SAFE_INTEGER
NOT_HASHED = ("prev_hash", "record_hash", "signature")   # the only fields canonical_json leaves out
GENESIS_HASH = "0" * 64
ROLES = ("nurse", "physician", "virtual_sitter", "charge_nurse", "secops_admin")
ALLOWED_ACTIONS = ("view_alert", "view_pose", "break_glass")
# Written by the system itself, not by a clinician: heartbeats from the audit daemon and sensor-plane
# anomalies from the edge device. They flow through the same hash chain and are signed like any record.
SYSTEM_ACTIONS = ("heartbeat", "camera_freeze", "visibility_collapse")
HEARTBEAT_EVERY = 10
HEARTBEAT_ACTOR, HEARTBEAT_ROLE, HEARTBEAT_RESOURCE = "sys-auditd-01", "secops_admin", "audit-chain"
EDGE_ACTOR, EDGE_ROLE = "sys-edge-01", "edge_sensor"
SYSTEM_WARD, SYSTEM_ROOM = "SYS", "SYS-00"
_SIGNATURE_HEX = re.compile(r"[0-9a-f]{128}")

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
# Fewest TOTAL records (n_events, heartbeats included) each mode needs so its pattern fits.
# audit_tamper edits the middle record of a clean log.
BREACH_MODES = ("none", "insider", "bulk_exfil", "break_glass", "audit_tamper")
_INJECTED = {"none": 0, "insider": BREACH_EVENTS, "bulk_exfil": BULK_EXFIL_PULLS,
             "break_glass": BREAK_GLASS_REPEATS, "audit_tamper": 0}


def _real_events(n_events: int) -> int:
    """Records that are not heartbeats: every HEARTBEAT_EVERY-th record (seq 10, 20, ...) is a heartbeat."""
    return n_events - n_events // HEARTBEAT_EVERY


def _min_events(real_needed: int) -> int:
    n = real_needed
    while _real_events(n) < real_needed:
        n += 1
    return n


BREACH_MIN_EVENTS = {"none": 0, "insider": _min_events(BREACH_EVENTS), "bulk_exfil": _min_events(BULK_EXFIL_PULLS),
                     "break_glass": _min_events(BREAK_GLASS_REPEATS), "audit_tamper": 5}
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


def _hashable(record: dict) -> bool:
    """Hashed fields must be strings, null or safe integers (not bools).

    Floats would not round-trip to the browser, and integers beyond 2**53 - 1 cannot be represented exactly in
    JavaScript, so web/chain.js refuses both and Python must refuse the same inputs."""
    for k, v in record.items():
        if k in NOT_HASHED:
            continue
        if v is None or isinstance(v, str):
            continue
        if isinstance(v, int) and not isinstance(v, bool) and abs(v) <= MAX_SAFE_INTEGER:
            continue
        return False
    return True


def _record_hash(record: dict, prev_hash: str) -> str:
    payload = {k: v for k, v in record.items() if k not in NOT_HASHED}
    return hashlib.sha256((prev_hash + _canonical_json(payload)).encode("utf-8")).hexdigest()


def _build_record(prev_hash, event_id, timestamp, actor_id, role, assigned_ward, room_id, action,
                  resource, incident_id=None, *, seq, signer=None) -> dict:
    """The one place a log record is constructed, chained and signed (logger and generator both use it)."""
    signer = signer or get_dev_signer()
    record = {
        "event_id": event_id,
        "seq": seq,
        "timestamp": timestamp,
        "actor_id": actor_id,
        "role": role,
        "assigned_ward": assigned_ward,
        "room_id": room_id,
        "action": action,
        "resource": resource,
        "incident_id": incident_id,
        "key_id": signer.key_id,
    }
    record["prev_hash"] = prev_hash
    record["record_hash"] = _record_hash(record, prev_hash)
    # Signed AFTER the hash, over the hex string of the hash (never the raw digest bytes).
    record["signature"] = signer.sign(message_for_hash(record["record_hash"])).hex()
    return record


def _tail_state(path: Path):
    """(record_hash, seq) of the last record in the file, or (GENESIS_HASH, 0) for a missing or empty file."""
    if not path.exists():
        return GENESIS_HASH, 0
    last = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            last = line
    if last is None:
        return GENESIS_HASH, 0
    try:
        rec = json.loads(last)
        tail, seq = rec["record_hash"], rec["seq"]
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError(f"{path}: last record is not hash-chained; refusing to extend a broken chain") from exc
    if not isinstance(tail, str) or not tail:
        raise ValueError(f"{path}: last record has no record_hash; refusing to extend a broken chain")
    if not isinstance(seq, int) or isinstance(seq, bool):
        raise ValueError(f"{path}: last record has no integer seq; refusing to extend a broken chain")
    return tail, seq


def log_access_event(log_path, event_id, actor_id, role, assigned_ward, room_id, action, resource,
                     timestamp=None, incident_id=None) -> None:
    """Append one hash-chained, signed access event to a JSONL file.

    The timestamp is the current UTC time unless one is given (the synthetic generator
    and the tests pass fixed times so their output is reproducible). `incident_id` is
    always written, as null unless given. The record's `seq` is the tail's seq plus one.
    """
    if not isinstance(event_id, str) or not event_id.strip():
        raise ValueError("event_id is required and must be a non-empty string")
    if action not in ALLOWED_ACTIONS + SYSTEM_ACTIONS:
        raise ValueError(f"unknown action {action!r}; allowed: {ALLOWED_ACTIONS + SYSTEM_ACTIONS}")
    _check_resource(resource)
    if timestamp is None:
        timestamp = datetime.now(timezone.utc)
    if isinstance(timestamp, datetime):
        timestamp = _iso(timestamp)
    path = Path(log_path)
    prev, last_seq = _tail_state(path)
    record = _build_record(prev, event_id, timestamp, actor_id, role, assigned_ward, room_id, action,
                           resource, incident_id, seq=last_seq + 1)
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(record) + "\n")


def verify_audit_chain(log_path: str, signer=None, checkpoint_path=None) -> dict:
    """Check every record's hash, its link to the previous record, its signature and its seq.

    Returns {"valid", "verified_count", "broken_at_event_id", "seq_ok", "signatures_valid",
    "first_bad_seq", "first_bad_signature_event_id"}.

    * verified_count / broken_at_event_id: the hash chain, as in Phase 2. The first record whose hash
      or link fails stops the count; verified_count is the number of records before it.
    * signatures_valid: every record carries a known key_id and a 128-hex-character raw r||s signature
      that verifies over its RECOMPUTED record_hash. Signing the recomputed hash is what makes an edit
      after the fact fail the signature too. first_bad_signature_event_id names the first failure.
    * seq_ok: `seq` runs 1, 2, 3, ... with no interior gap, repeat or reorder. first_bad_seq is the
      expected seq at the first violation. Deleting the TAIL leaves seq contiguous, so seq_ok stays true.
    * checkpoint_path (optional): also compare the log with its signed checkpoint (src/anchor.py) and add the
      result under "anchor". `valid` is NOT affected: a truncated tail stays valid for the chain by design.
    * valid is true only if all three hold. Missing or malformed seq, key_id or signature, an unknown
      key_id, and floats or booleans in a hashed field all fail closed. An empty file is valid. A line
      that is not a JSON object raises ValueError naming its 1-based line number.
    """
    path = Path(log_path)
    if not path.is_file():
        raise FileNotFoundError(f"Access log not found: {path}")
    signer = signer or get_dev_signer()
    expected_prev, expected_seq = GENESIS_HASH, 1
    verified, hash_intact, broken_at = 0, True, None
    seq_ok, first_bad_seq = True, None
    sigs_ok, first_bad_sig = True, None
    with open(path, encoding="utf-8") as f:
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
            fresh = None
            hash_ok = (isinstance(stored_prev, str) and isinstance(stored_hash, str) and _hashable(record))
            if hash_ok:
                fresh = _record_hash(record, stored_prev)
                hash_ok = stored_prev == expected_prev and stored_hash == fresh
            if hash_ok and hash_intact:
                verified += 1
                expected_prev = stored_hash
            elif hash_intact:
                hash_intact, broken_at = False, record.get("event_id")
            seq = record.get("seq")
            if seq_ok and not (isinstance(seq, int) and not isinstance(seq, bool) and seq == expected_seq):
                seq_ok, first_bad_seq = False, expected_seq
            expected_seq += 1
            if sigs_ok:
                sig = record.get("signature")
                good = (fresh is not None and record.get("key_id") == signer.key_id
                        and isinstance(sig, str) and _SIGNATURE_HEX.fullmatch(sig) is not None
                        and signer.verify(message_for_hash(fresh), bytes.fromhex(sig)))
                if not good:
                    sigs_ok, first_bad_sig = False, record.get("event_id")
    result = {"valid": hash_intact and seq_ok and sigs_ok, "verified_count": verified,
              "broken_at_event_id": broken_at, "seq_ok": seq_ok, "signatures_valid": sigs_ok,
              "first_bad_seq": first_bad_seq, "first_bad_signature_event_id": first_bad_sig}
    if checkpoint_path is not None:
        from src.anchor import verify_chain_checkpoint   # imported here: anchor.py imports from this package too
        result["anchor"] = verify_chain_checkpoint(log_path, checkpoint_path, signer)
    return result


def _actors():
    return [
        {"actor_id": f"u-{ROLES[i % len(ROLES)]}-{i + 1:02d}", "role": ROLES[i % len(ROLES)],
         "ward": WARDS[i % len(WARDS)]}
        for i in range(15)
    ]


def _room(rng, ward):
    return f"{ward}-{rng.randint(1, ROOMS_PER_WARD):02d}"


def generate_synthetic_access_log(log_path, n_events, seed, breach_mode="none") -> None:
    """Write a deterministic, hash-chained, signed synthetic access log of exactly n_events records.

    n_events counts every record. Every 10th record (seq 10, 20, ...) is a heartbeat from the audit
    daemon, stamped with the previous record's time, so the clinical and attack events fill the rest.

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
    n_normal = _real_events(n_events) - _INJECTED[breach_mode]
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
    prev, last_when = GENESIS_HASH, BASE_DAY
    tamper_at = n_events // 2 if breach_mode == "audit_tamper" else None
    real = iter(events)
    with open(Path(log_path), "w", encoding="utf-8", newline="\n") as f:
        for i in range(n_events):
            seq = i + 1
            event_id = str(uuid.UUID(int=rng.getrandbits(128), version=4))
            if seq % HEARTBEAT_EVERY == 0:
                when, room, action = last_when, SYSTEM_ROOM, "heartbeat"
                who = {"actor_id": HEARTBEAT_ACTOR, "role": HEARTBEAT_ROLE, "ward": SYSTEM_WARD}
                resource = HEARTBEAT_RESOURCE
            else:
                when, who, room, action, resource = next(real)
                who = {"actor_id": who["actor_id"], "role": who["role"], "ward": who["ward"]}
            record = _build_record(prev, event_id, _iso(when), who["actor_id"], who["role"], who["ward"],
                                   room, action, resource, seq=seq)
            prev, last_when = record["record_hash"], when
            if i == tamper_at:
                record["actor_id"] = "u-forged-00"           # edited after hashing AND signing: hash and signature fail
            f.write(json.dumps(record) + "\n")
