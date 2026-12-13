import re

import pytest

from src.rule_catalog import CATALOG_PATH, LEVELS, load_catalog

EXPECTED_TITLES = {
    "Off-Ward Access To Patient Monitoring Data",
    "Bulk Telemetry Exfiltration By One Account",
    "Repeated Break-Glass Access By One Account",
    "Audit Log Chain Integrity Failure",
    "Repeated Camera Freeze Suggests Replayed Feed",
    "Repeated Visibility Collapse Suggests Sensor Blinding",
}


def test_catalog_has_exactly_the_six_rules():
    assert set(load_catalog()) == EXPECTED_TITLES


def test_every_entry_is_complete_and_well_formed():
    for title, e in load_catalog().items():
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", e["mitre_id"]), title
        if "atlas_id" in e:
            assert re.fullmatch(r"AML\.T\d{4}(\.\d{3})?", e["atlas_id"]) and e["atlas_name"].strip(), title
        assert e["mitre_name"].strip() and e["action"].strip(), title
        assert e["level"] in LEVELS, title
        assert e["plane"] in ("access", "sensor", "integrity"), title
        assert re.fullmatch(r"[a-z_]+\.yml", e["file"]), title


def test_files_and_titles_are_unique():
    cat = load_catalog()
    assert len({e["file"] for e in cat.values()}) == len(cat)


def test_missing_catalog_raises_file_not_found(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_catalog(tmp_path / "nope.yml")


def test_catalog_lives_in_docs():
    assert CATALOG_PATH.name == "rule_catalog.yml" and CATALOG_PATH.parent.name == "docs"


def test_only_the_sensor_plane_rules_carry_an_atlas_mapping():
    cat = load_catalog()
    assert {t for t, e in cat.items() if "atlas_id" in e} == {
        "Repeated Camera Freeze Suggests Replayed Feed", "Repeated Visibility Collapse Suggests Sensor Blinding"}
    assert all(e["atlas_id"] == "AML.T0015" for e in cat.values() if "atlas_id" in e)


def test_half_an_atlas_mapping_is_refused(tmp_path):
    p = tmp_path / "c.yml"
    p.write_text("rules:\n  - {title: T, file: t.yml, level: low, mitre_id: T1000, mitre_name: N, action: A, atlas_id: AML.T0015}\n")
    with pytest.raises(ValueError, match="atlas"):
        load_catalog(p)


def test_every_rule_names_its_plane():
    cat = load_catalog()
    planes = {t: e["plane"] for t, e in cat.items()}
    assert planes == {
        "Off-Ward Access To Patient Monitoring Data": "access",
        "Bulk Telemetry Exfiltration By One Account": "access",
        "Repeated Break-Glass Access By One Account": "access",
        "Audit Log Chain Integrity Failure": "integrity",
        "Repeated Camera Freeze Suggests Replayed Feed": "sensor",
        "Repeated Visibility Collapse Suggests Sensor Blinding": "sensor",
    }


@pytest.mark.parametrize("plane_line", ["", "plane: network\n", "plane: ''\n"])
def test_a_missing_or_unknown_plane_is_refused(tmp_path, plane_line):
    p = tmp_path / "c.yml"
    entry = "{title: T, file: t.yml, level: low, mitre_id: T1000, mitre_name: N, action: A}"
    body = f"rules:\n  - {entry[:-1]}, {plane_line.strip()}}}\n" if plane_line.strip() else f"rules:\n  - {entry}\n"
    p.write_text(body)
    with pytest.raises(ValueError, match="plane|missing"):
        load_catalog(p)
