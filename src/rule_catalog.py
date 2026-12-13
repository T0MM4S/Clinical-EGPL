"""Load docs/rule_catalog.yml: the one place rule titles map to MITRE techniques and analyst actions."""
from pathlib import Path

import yaml

CATALOG_PATH = Path(__file__).resolve().parent.parent / "docs" / "rule_catalog.yml"
LEVELS = ("informational", "low", "medium", "high", "critical")
_FIELDS = ("title", "file", "level", "plane", "mitre_id", "mitre_name", "action")
PLANES = ("access", "sensor", "integrity")
_OPTIONAL = ("atlas_id", "atlas_name")   # MITRE ATLAS mapping, present on sensor-plane rules only


def load_catalog(path=None) -> dict:
    """Return {rule title: entry}. Raises FileNotFoundError if missing, ValueError if malformed."""
    path = Path(path or CATALOG_PATH)
    if not path.is_file():
        raise FileNotFoundError(f"Rule catalog not found: {path}")
    doc = yaml.safe_load(path.read_text()) or {}
    out = {}
    for entry in doc.get("rules", []):
        missing = [f for f in _FIELDS if not str(entry.get(f, "")).strip()]
        if missing:
            raise ValueError(f"{path}: rule entry {entry.get('title')!r} is missing {missing}")
        if entry["plane"] not in PLANES:
            raise ValueError(f"{path}: rule entry {entry.get('title')!r} has plane {entry['plane']!r}; expected one of {PLANES}")
        if bool(entry.get("atlas_id")) != bool(entry.get("atlas_name")):
            raise ValueError(f"{path}: rule entry {entry.get('title')!r} needs both atlas_id and atlas_name or neither")
        out[entry["title"]] = dict(entry)
    return out
