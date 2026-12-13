"""Stage 5 (detect): run real Sigma rules (pySigma) over the JSONL access log.

Returns one record per rule match: {"rule_title", "event_id", "matched": True}.
Before matching, the log's hash chain is verified; if it fails, one synthetic event
(event_id "meta-tamper", action "chain_integrity_failure") is added so a rule can report it.
Non-matches are not listed, so an empty list means nothing was detected.
For a correlation rule the event_id is the event that tipped it over its threshold,
and a burst is reported once, not once per extra event.
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sigma.collection import SigmaCollection

from src.audit import verify_audit_chain
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaError
from sigma.matching import Event, EventLogSource, SigmaMatcher

LOGSOURCE = EventLogSource(category="access_log", product="patient_safety_lab")


META_TAMPER_ID = "meta-tamper"
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _load_events(log_path: Path) -> list:
    events = []
    with open(log_path, encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                when = datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00"))
                if not isinstance(record.get("event_id"), str) or not record["event_id"].strip():
                    raise ValueError("event_id is missing or empty")
                if when.tzinfo is None:
                    raise ValueError("timestamp has no timezone; use UTC such as 2026-01-12T09:00:00Z")
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                raise ValueError(f"{log_path}: line {line_no}: unreadable event ({exc})") from exc
            # Parsing step (what a SIEM field extraction would do): derive the ward a room belongs to,
            # so the rule can compare it to assigned_ward for equality instead of by prefix.
            room = record.get("room_id")
            ward = room.split("-", 1)[0] if isinstance(room, str) else ""
            events.append(Event(timestamp=when, logsource=LOGSOURCE, data={**record, "room_ward": ward}))
    events.sort(key=lambda e: e.timestamp)   # correlation needs chronological order
    return events


def _meta_tamper_event(events: list, broken_at: str) -> Event:
    """The synthetic event for a broken chain, stamped one second after the latest real event."""
    when = (events[-1].timestamp if events else _EPOCH) + timedelta(seconds=1)
    return Event(timestamp=when, logsource=LOGSOURCE, data={
        "event_id": META_TAMPER_ID, "timestamp": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "actor_id": "system", "role": "system", "assigned_ward": "", "room_id": "", "room_ward": "",
        "action": "chain_integrity_failure", "resource": "audit_log", "incident_id": None,
        "broken_at_event_id": broken_at,
    })


_UNSET = object()
REAL_RULES_DIR = Path(__file__).resolve().parent.parent / "detection-rules"


def run_sigma_rules(log_path: str, rules_dir: str, checkpoint_path=None, manifest_path=_UNSET) -> list[dict]:
    log_path, rules_dir = Path(log_path), Path(rules_dir)
    if not log_path.is_file():
        raise FileNotFoundError(f"Access log not found: {log_path}")
    if not rules_dir.is_dir():
        raise FileNotFoundError(f"Rules directory not found: {rules_dir}")

    # Supply chain: the shipped rule pack must match its signed manifest before any rule is parsed. Any other
    # directory (the small fixtures unit tests build) is checked only when the caller names a manifest.
    is_real = rules_dir.resolve() == REAL_RULES_DIR.resolve()
    if is_real or manifest_path is not _UNSET:
        from src.manifest import RULEPACK_MANIFEST_PATH, load_trusted_key_ids, verify_rulepack_manifest
        verify_rulepack_manifest(str(RULEPACK_MANIFEST_PATH if manifest_path is _UNSET else manifest_path),
                                 str(rules_dir), load_trusted_key_ids())

    try:
        collection = SigmaCollection.load_ruleset([rules_dir])
        if not collection.rules:
            raise ValueError(f"no Sigma rules found in {rules_dir}")
        output_ids = {rule.id for rule in collection.get_output_rules()}
        events = _load_events(log_path)          # validates every line first (line-numbered errors)
        chain = verify_audit_chain(str(log_path), checkpoint_path=checkpoint_path)
        anchor = chain.get("anchor")
        if not chain["valid"]:
            # A hash break names its record; a log that only fails its signatures or seq (recomputed
            # chain) names the first record whose signature failed.
            culprit = chain["broken_at_event_id"] or chain["first_bad_signature_event_id"]
            events.append(_meta_tamper_event(events, str(culprit)))
        elif anchor is not None and not anchor["anchored"]:
            # The chain is intact but the signed checkpoint disagrees: the tail was cut (or the log replaced).
            events.append(_meta_tamper_event(events, f"anchor:{anchor['reason']}"))
        matches = SigmaMatcher(collection).bulk_match(events)
    except SigmaError as exc:
        raise ValueError(f"invalid Sigma rule set in {rules_dir}: {exc}") from exc

    results, seen, reported_windows = [], set(), {}      # identity-based: distinct events may share an event_id
    for match in matches:
        rule = match.rule
        if rule.id not in output_ids:      # base rules used only by a correlation stay silent
            continue
        title = rule.title
        if isinstance(rule, SigmaCorrelationRule):
            group = (rule.id, tuple(sorted((match.group_values or {}).items())))
            window = {id(e) for e in match.events}
            if window & reported_windows.get(group, set()):
                continue                   # same burst, one more event: already reported
            reported_windows.setdefault(group, set()).update(window)
            trigger = max(match.events, key=lambda e: e.timestamp)
            triggers = [trigger]
        else:
            triggers = list(match.events)
        for e in triggers:
            if (title, id(e)) not in seen:
                seen.add((title, id(e)))
                results.append({"rule_title": title, "event_id": e.data["event_id"], "matched": True})
    return results
