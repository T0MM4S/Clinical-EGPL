"""Stage 5b (investigate): turn raw rule matches into one analyst-ready incident.

    build_incident(matches, events, chain_status=None, anchor_status=None) -> dict | None

`matches` is the output of run_sigma_rules; `events` is the raw access log (a list of dicts);
`chain_status` is the dict from verify_audit_chain (report.py calls it and passes it in), and
`anchor_status` the dict from src.anchor.verify_chain_checkpoint (included in the incident when given).
MITRE ATT&CK ids and the recommended analyst action come from docs/rule_catalog.yml, the same
file docs/THREAT_MODEL.md is checked against, so the two cannot drift.

    correlate_incidents(matches, events, window_seconds=300) -> list[list[dict]]
    build_incident_from_group(group, events, rule_catalog, chain_status=None, anchor_status=None) -> dict

correlate_incidents groups matches that follow one another within `window_seconds` (transitively, regardless of
actor); build_incident_from_group turns one group into an incident with a time-ordered `chain_stages` list and
escalates `severity` to critical only when the stages span two or more planes. build_incident itself is unchanged.

A match whose event_id is not a line in `events` (the synthetic "meta-tamper" event that
detect.py adds for a broken chain) is kept as a synthetic timeline entry. The function reads its
inputs and never changes them. It returns None when nothing matched.
"""
import hashlib
import json
from datetime import datetime, timedelta

from src.rule_catalog import LEVELS, load_catalog

WINDOW = timedelta(minutes=5)          # how much surrounding activity an incident's timeline pulls in
CORRELATION_WINDOW_SECONDS = 300       # how close in time two matches must be to belong to one chain


def _when(event):
    return datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))


def build_incident(matches: list, events: list, chain_status: dict | None = None,
                   anchor_status: dict | None = None) -> dict | None:
    if not matches:
        return None
    catalog = load_catalog()
    by_id = {}
    for e in events:
        by_id.setdefault(e["event_id"], []).append(e)

    counts, order = {}, []
    for m in matches:
        title = m["rule_title"]
        if title not in catalog:
            raise ValueError(f"rule {title!r} is not in the rule catalog (docs/rule_catalog.yml)")
        if title not in counts:
            order.append(title)
        counts[title] = counts.get(title, 0) + 1
    rules = []
    for t in sorted(order, key=lambda t: (-LEVELS.index(catalog[t]["level"]), t)):
        rule = {"title": t, "level": catalog[t]["level"], "mitre_id": catalog[t]["mitre_id"],
                "mitre_name": catalog[t]["mitre_name"], "action": catalog[t]["action"], "n_matches": counts[t]}
        if catalog[t].get("atlas_id"):                   # sensor-plane rules also carry a MITRE ATLAS mapping
            rule.update(atlas_id=catalog[t]["atlas_id"], atlas_name=catalog[t]["atlas_name"])
        rules.append(rule)

    matched_real, synthetic_ids = [], []
    for m in matches:
        found = by_id.get(m["event_id"])
        if found:
            matched_real.extend(found)
        elif m["event_id"] not in synthetic_ids:
            synthetic_ids.append(m["event_id"])
    actors = sorted({e["actor_id"] for e in matched_real})

    timeline = {}
    for e in matched_real:
        timeline[id(e)] = e
    matched_times = [_when(e) for e in matched_real]
    for e in events:
        if e["actor_id"] in actors and any(abs(_when(e) - t) <= WINDOW for t in matched_times):
            timeline[id(e)] = e
    entries = [dict(e) for e in timeline.values()]
    entries += [{"event_id": i, "synthetic": True, "timestamp": None, "actor_id": None,
                 "action": "chain_integrity_failure"} for i in synthetic_ids]
    entries.sort(key=lambda e: (e["timestamp"] is None, e["timestamp"] or "", e["event_id"]))

    digest = hashlib.sha256(json.dumps(
        [sorted(counts), sorted(m["event_id"] for m in matches)], separators=(",", ":")).encode()).hexdigest()
    actions = []
    for r in rules:
        if r["action"] not in actions:
            actions.append(r["action"])
    return {
        "incident_id": f"INC-{digest[:12]}",
        "severity": rules[0]["level"],
        "affected_actor_ids": actors,
        "rules": rules,
        "recommended_actions": actions,
        "chain_status": dict(chain_status) if chain_status is not None else None,
        "anchor_status": dict(anchor_status) if anchor_status is not None else None,
        "timeline": entries,
    }


def _placed(match, by_id):
    """(datetime, timestamp string) for a match: its event's timestamp, else its own `timestamp`, else None."""
    event = by_id.get(match["event_id"])
    stamp = event["timestamp"] if event else match.get("timestamp")
    if not isinstance(stamp, str):
        return None
    return _when({"timestamp": stamp}), stamp


def correlate_incidents(matches: list, events: list, window_seconds: float = CORRELATION_WINDOW_SECONDS) -> list:
    """Group matches into chains: sort by time, start a new group when the gap from the group's latest match is
    more than `window_seconds` (a gap of exactly the window merges). Because each match is compared with the
    previous one in the group, chaining is transitive. Actor is ignored: sensor and integrity events have none.
    A match that cannot be placed in time (a synthetic event with no timestamp) is left out of every group."""
    by_id = {}
    for e in events:
        by_id.setdefault(e["event_id"], e)
    placed = []
    for m in matches:
        when = _placed(m, by_id)
        if when is not None:
            placed.append((when[0], m["event_id"], m))
    placed.sort(key=lambda t: (t[0], t[1]))
    groups, last = [], None
    for when, _, m in placed:
        if last is not None and (when - last).total_seconds() <= window_seconds:
            groups[-1].append(m)
        else:
            groups.append([m])
        last = when
    return groups


def build_incident_from_group(group: list, events: list, rule_catalog: dict, chain_status: dict | None = None,
                              anchor_status: dict | None = None) -> dict:
    """One incident for a correlated group: everything build_incident produces, plus `chain_stages`, and
    severity critical when the stages span two or more distinct planes (otherwise the highest member level)."""
    incident = build_incident(group, events, chain_status, anchor_status)
    if incident is None:
        raise ValueError("cannot build an incident from an empty group")
    by_id = {}
    for e in events:
        by_id.setdefault(e["event_id"], e)
    stages = []
    for m in group:
        title = m["rule_title"]
        if title not in rule_catalog:
            raise ValueError(f"rule {title!r} is not in the rule catalog (docs/rule_catalog.yml)")
        when = _placed(m, by_id)
        if when is None:
            raise ValueError(f"match {m['event_id']!r} has no timestamp, so it cannot be placed in a chain")
        stages.append((when[0], m["event_id"], {"rule_title": title, "plane": rule_catalog[title]["plane"],
                                                "event_id": m["event_id"], "timestamp": when[1]}))
    stages.sort(key=lambda t: (t[0], t[1]))
    incident["chain_stages"] = [t[2] for t in stages]
    if len({st["plane"] for st in incident["chain_stages"]}) >= 2:
        incident["severity"] = "critical"
    return incident
