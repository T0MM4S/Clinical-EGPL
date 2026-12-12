"""Stage 5b (investigate): turn raw rule matches into one analyst-ready incident.

    build_incident(matches, events, chain_status=None, anchor_status=None) -> dict | None

`matches` is the output of run_sigma_rules; `events` is the raw access log (a list of dicts);
`chain_status` is the dict from verify_audit_chain (report.py calls it and passes it in), and
`anchor_status` the dict from src.anchor.verify_chain_checkpoint (included in the incident when given).
MITRE ATT&CK ids and the recommended analyst action come from docs/rule_catalog.yml, the same
file docs/THREAT_MODEL.md is checked against, so the two cannot drift.

A match whose event_id is not a line in `events` (the synthetic "meta-tamper" event that
detect.py adds for a broken chain) is kept as a synthetic timeline entry. The function reads its
inputs and never changes them. It returns None when nothing matched.
"""
import hashlib
import json
from datetime import datetime, timedelta

from src.rule_catalog import LEVELS, load_catalog

WINDOW = timedelta(minutes=5)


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
