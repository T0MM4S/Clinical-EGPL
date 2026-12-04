"""Stage 5 (detect): run real Sigma rules (pySigma) over the JSONL access log.

Returns one record per rule match: {"rule_title", "event_id", "matched": True}.
Non-matches are not listed, so an empty list means nothing was detected.
For a correlation rule the event_id is the event that tipped it over its threshold,
and a burst is reported once, not once per extra event.
"""
import json
from datetime import datetime
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaError
from sigma.matching import Event, EventLogSource, SigmaMatcher

LOGSOURCE = EventLogSource(category="access_log", product="patient_safety_lab")


def _load_events(log_path: Path) -> list:
    events = []
    with open(log_path) as f:
        for line_no, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                when = datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00"))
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


def run_sigma_rules(log_path: str, rules_dir: str) -> list[dict]:
    log_path, rules_dir = Path(log_path), Path(rules_dir)
    if not log_path.is_file():
        raise FileNotFoundError(f"Access log not found: {log_path}")
    if not rules_dir.is_dir():
        raise FileNotFoundError(f"Rules directory not found: {rules_dir}")

    try:
        collection = SigmaCollection.load_ruleset([rules_dir])
        if not collection.rules:
            raise ValueError(f"no Sigma rules found in {rules_dir}")
        output_ids = {rule.id for rule in collection.get_output_rules()}
        events = _load_events(log_path)
        matches = SigmaMatcher(collection).bulk_match(events)
    except SigmaError as exc:
        raise ValueError(f"invalid Sigma rule set in {rules_dir}: {exc}") from exc

    results, seen, reported_windows = [], set(), {}
    for match in matches:
        rule = match.rule
        if rule.id not in output_ids:      # base rules used only by a correlation stay silent
            continue
        title = rule.title
        if isinstance(rule, SigmaCorrelationRule):
            group = (rule.id, tuple(sorted((match.group_values or {}).items())))
            window = {e.data["event_id"] for e in match.events}
            if window & reported_windows.get(group, set()):
                continue                   # same burst, one more event: already reported
            reported_windows.setdefault(group, set()).update(window)
            trigger = max(match.events, key=lambda e: e.timestamp)
            event_ids = [trigger.data["event_id"]]
        else:
            event_ids = [e.data["event_id"] for e in match.events]
        for event_id in event_ids:
            if (title, event_id) not in seen:
                seen.add((title, event_id))
                results.append({"rule_title": title, "event_id": event_id, "matched": True})
    return results
