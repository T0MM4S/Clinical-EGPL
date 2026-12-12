"""Phase 3 Task 1: bundling real checkpoint JSON into the static demo page."""
import json
import re
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from build_web_demo import SCENARIOS, STAGES, build_bundle  # noqa: E402

CHECKPOINTS = ROOT / "checkpoints"
BLOCK = re.compile(r'<script id="bundle-data" type="application/json">(.*?)</script>', re.S)


def bundle_of(html: str) -> dict:
    blocks = BLOCK.findall(html)
    assert len(blocks) == 1, "exactly one bundle-data block"
    return json.loads(blocks[0])


@pytest.fixture
def cps(tmp_path):
    dst = tmp_path / "checkpoints"
    shutil.copytree(CHECKPOINTS, dst)
    return dst


def test_scenarios_and_stages_match_the_backend():
    from src.report import SCENARIOS as BACKEND
    assert tuple(SCENARIOS) == tuple(BACKEND)
    assert STAGES == ("01_extract", "02_classify", "03_evaluate", "04_audit", "05_detect", "06_report")


def test_happy_path_embeds_every_real_checkpoint_verbatim(tmp_path):
    out = tmp_path / "web" / "index.html"             # parent directory is created
    assert build_bundle(str(CHECKPOINTS), str(out)) is None
    data = bundle_of(out.read_text(encoding="utf-8"))
    assert data["scenario_order"] == list(SCENARIOS)
    assert set(data["scenarios"]) == set(SCENARIOS)
    for name in SCENARIOS:
        assert list(data["scenarios"][name]) == list(STAGES) + ["chain_checkpoint"]
        for stage in STAGES:
            assert data["scenarios"][name][stage] == json.loads((CHECKPOINTS / name / f"{stage}.json").read_text(encoding="utf-8"))
        assert data["scenarios"][name]["chain_checkpoint"] == json.loads(
            (CHECKPOINTS / name / "chain_checkpoint.json").read_text(encoding="utf-8"))


def test_signing_block_carries_only_the_public_dev_key(tmp_path):
    out = tmp_path / "index.html"
    build_bundle(str(CHECKPOINTS), str(out))
    html = out.read_text(encoding="utf-8")
    sig = bundle_of(html)["signing"]
    assert sig["key_id"] == "dev-ec-p256-01" and sig["insecure"] is True
    assert sig["signature_encoding"].startswith("raw 64-byte")
    assert "PRIVATE" not in html
    private = (ROOT / "keys" / "dev" / "INSECURE-ec-p256-private.pem").read_text(encoding="ascii")
    assert "".join(l for l in private.splitlines() if not l.startswith("-----"))[:40] not in html


def test_build_refuses_floats_bools_and_missing_checkpoints(tmp_path):
    import shutil
    for kind in ("float", "bool", "missing"):
        cp = tmp_path / kind
        shutil.copytree(CHECKPOINTS, cp)
        if kind == "missing":
            (cp / "clean_catch" / "chain_checkpoint.json").unlink()
            with pytest.raises(FileNotFoundError):
                build_bundle(str(cp), str(tmp_path / f"{kind}.html"))
            continue
        path = cp / "clean_catch" / "04_audit.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        doc["events"][0]["seq"] = 1.0 if kind == "float" else True
        path.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(ValueError):
            build_bundle(str(cp), str(tmp_path / f"{kind}.html"))
        assert not (tmp_path / f"{kind}.html").exists()


def test_rule_catalog_is_serialised_as_json(tmp_path):
    out = tmp_path / "index.html"
    build_bundle(str(CHECKPOINTS), str(out))
    cat = bundle_of(out.read_text(encoding="utf-8"))["rule_catalog"]
    assert len(cat) == 6
    assert {"title", "file", "level", "mitre_id", "mitre_name", "action"} <= set(cat[0])
    assert {c["mitre_id"] for c in cat} == {"T1078", "T1213", "T1548", "T1070", "T1565.002", "T1499"}


def test_output_is_deterministic(tmp_path):
    a, b = tmp_path / "a.html", tmp_path / "b.html"
    build_bundle(str(CHECKPOINTS), str(a))
    build_bundle(str(CHECKPOINTS), str(b))
    assert a.read_bytes() == b.read_bytes()


def test_missing_stage_names_scenario_and_stage(cps, tmp_path):
    (cps / "clean_catch" / "05_detect.json").unlink()
    with pytest.raises(FileNotFoundError, match="clean_catch.*05_detect"):
        build_bundle(str(cps), str(tmp_path / "o.html"))
    assert not (tmp_path / "o.html").exists()          # nothing half-written


def test_missing_scenario_directory_is_named(cps, tmp_path):
    shutil.rmtree(cps / "audit_tamper")
    with pytest.raises(FileNotFoundError, match="audit_tamper"):
        build_bundle(str(cps), str(tmp_path / "o.html"))


def test_malformed_json_names_the_file(cps, tmp_path):
    (cps / "insider_breach" / "04_audit.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="insider_breach.*04_audit"):
        build_bundle(str(cps), str(tmp_path / "o.html"))


def test_wrong_scenario_or_stage_inside_a_file_is_malformed(cps, tmp_path):
    p = cps / "adl_near_miss" / "02_classify.json"
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["scenario"] = "clean_catch"
    p.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ValueError, match="adl_near_miss.*02_classify"):
        build_bundle(str(cps), str(tmp_path / "o.html"))


def test_non_object_checkpoint_is_malformed(cps, tmp_path):
    (cps / "clean_catch" / "06_report.json").write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(ValueError, match="clean_catch.*06_report"):
        build_bundle(str(cps), str(tmp_path / "o.html"))


def test_script_close_tags_and_line_separators_in_data_cannot_break_the_block(cps, tmp_path):
    p = cps / "clean_catch" / "06_report.json"
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["headline"] = "x</script><img src=x onerror=alert(1)>     <!-- y"
    p.write_text(json.dumps(doc), encoding="utf-8")
    out = tmp_path / "o.html"
    build_bundle(str(cps), str(out))
    html = out.read_text(encoding="utf-8")
    block = BLOCK.search(html).group(0)
    assert block.count("</script>") == 1                # only the block's own closing tag
    assert "<img" not in html and "<!--" not in BLOCK.findall(html)[0]
    assert "\\u003c" in html
    assert bundle_of(html)["scenarios"]["clean_catch"]["06_report"]["headline"] == doc["headline"]


def test_custom_template_gets_the_block_at_its_marker(tmp_path):
    tpl = tmp_path / "t.html"
    tpl.write_text("<!doctype html><title>t</title><main>hi</main>\n<!--BUNDLE_DATA-->\n<p>end</p>", encoding="utf-8")
    out = tmp_path / "o.html"
    build_bundle(str(CHECKPOINTS), str(out), template_path=str(tpl))
    html = out.read_text(encoding="utf-8")
    assert html.index("<main>hi</main>") < html.index('id="bundle-data"') < html.index("<p>end</p>")
    assert "<!--BUNDLE_DATA-->" not in html


def test_template_without_marker_is_an_error(tmp_path):
    tpl = tmp_path / "t.html"
    tpl.write_text("<p>no marker</p>", encoding="utf-8")
    with pytest.raises(ValueError, match="BUNDLE_DATA"):
        build_bundle(str(CHECKPOINTS), str(tmp_path / "o.html"), template_path=str(tpl))


def test_output_has_no_external_references(tmp_path):
    out = tmp_path / "o.html"
    build_bundle(str(CHECKPOINTS), str(out))
    html = BLOCK.sub("", out.read_text(encoding="utf-8"))
    # the page's own relative script/link tags are allowed; anything absolute or networked is not
    assert not re.search(r"https?://|fetch\(|<script[^>]+src=\"(?:[a-z]+:)?//|<link[^>]+href=\"(?:[a-z]+:)?//", html)


def test_parity_fixture_hash_is_python_computed(tmp_path):
    from src.audit import _record_hash
    out = tmp_path / "o.html"
    build_bundle(str(CHECKPOINTS), str(out))
    fx = bundle_of(out.read_text(encoding="utf-8"))["parity_fixture"]
    rec = fx["record"]
    assert rec["prev_hash"] == "0" * 64
    assert all(v is None or isinstance(v, str) for v in rec.values())
    assert fx["record_hash"] == _record_hash(rec, rec["prev_hash"])
    blob = "".join(v for v in rec.values() if isinstance(v, str))
    assert any(c in blob for c in ('"', "\\", "\n", "\U0001F600")) and any(ord(c) > 127 for c in blob)
