import re

import pytest

from src.rule_catalog import CATALOG_PATH, LEVELS, load_catalog

EXPECTED_TITLES = {
    "Off-Ward Access To Patient Monitoring Data",
    "Bulk Telemetry Exfiltration By One Account",
    "Repeated Break-Glass Access By One Account",
    "Audit Log Chain Integrity Failure",
}


def test_catalog_has_exactly_the_four_phase_2_rules():
    assert set(load_catalog()) == EXPECTED_TITLES


def test_every_entry_is_complete_and_well_formed():
    for title, e in load_catalog().items():
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", e["mitre_id"]), title
        assert e["mitre_name"].strip() and e["action"].strip(), title
        assert e["level"] in LEVELS, title
        assert re.fullmatch(r"[a-z_]+\.yml", e["file"]), title


def test_files_and_titles_are_unique():
    cat = load_catalog()
    assert len({e["file"] for e in cat.values()}) == len(cat)


def test_missing_catalog_raises_file_not_found(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_catalog(tmp_path / "nope.yml")


def test_catalog_lives_in_docs():
    assert CATALOG_PATH.name == "rule_catalog.yml" and CATALOG_PATH.parent.name == "docs"
