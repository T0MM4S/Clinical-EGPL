"""Generated artifacts are LF on every platform.

.gitattributes pins the committed files to LF, so the writers must emit LF too: Python's text mode would otherwise
write CRLF on Windows and every drift test would fail there. These tests check the bytes of a fresh export and, because
a Linux run cannot produce CRLF by itself, also check that every writer says `newline="\\n"` explicitly.
"""
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scenarios"))

import build_scenarios  # noqa: E402
from build_web_demo import build_bundle  # noqa: E402
from src.manifest import render_manifest, write_manifests  # noqa: E402
from src.report import SCENARIOS, export_all  # noqa: E402

# Writers of generated artifacts. src/extract.py is deliberately absent: it writes pose.csv with csv.writer, whose
# CRLF terminator is the committed form (the file is marked -text in .gitattributes).
GENERATOR_FILES = ["src/anchor.py", "src/audit.py", "src/report.py", "scripts/build_manifests.py",
                   "scripts/build_web_demo.py", "scenarios/build_scenarios.py", "src/manifest.py"]


def _call_name(node):
    f = node.func
    return f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")


def _writers_missing_lf(path, source=None):
    tree = ast.parse(source if source is not None else (ROOT / path).read_text(encoding="utf-8"))
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        kw = {k.arg: k.value for k in node.keywords}
        is_open_for_write = (name == "open" and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant)
                             and any(c in str(node.args[1].value) for c in "wax"))
        if name == "write_text" or is_open_for_write:
            nl = kw.get("newline")
            if not (isinstance(nl, ast.Constant) and nl.value == "\n"):
                bad.append(f"{path}:{node.lineno} {name}")
    return bad


def test_every_generated_artifact_writer_asks_for_lf_explicitly():
    missing = [b for f in GENERATOR_FILES for b in _writers_missing_lf(f)]
    assert missing == []


def test_the_writer_check_would_catch_a_platform_native_write():
    native = 'from pathlib import Path\nPath("x").write_text("a")\nopen("y", "w").write("b")\n'
    assert len(_writers_missing_lf("w.py", native)) == 2
    fixed = ('from pathlib import Path\nPath("x").write_text("a", newline="\\n")\n'
             'open("y", "w", newline="\\n").write("b")\nopen("z").read()\n')
    assert _writers_missing_lf("w.py", fixed) == []


def test_a_fresh_export_has_no_crlf_in_any_lf_pinned_file(tmp_path):
    scenarios = tmp_path / "scenarios"
    build_scenarios.build(str(scenarios))
    export_all(str(tmp_path / "checkpoints"), scenarios_dir=str(scenarios), tracking_uri=(tmp_path / "mlruns").as_uri())
    build_bundle(str(tmp_path / "checkpoints"), str(tmp_path / "index.html"))
    manifests = write_manifests(ROOT)
    files = ([tmp_path / "index.html"]
             + sorted((tmp_path / "checkpoints").rglob("*.json")) + sorted((tmp_path / "checkpoints").rglob("*.jsonl"))
             + sorted(scenarios.rglob("access_log.jsonl")) + sorted(scenarios.rglob("scenario.json")))
    assert len(files) > 7 * 6 + 7 * 2
    assert {p.parent.name for p in (tmp_path / "checkpoints").rglob("05_detect.json")} == set(SCENARIOS)
    crlf = [str(p.relative_to(tmp_path)) for p in files if b"\r\n" in p.read_bytes()]
    assert crlf == []
    assert set(manifests) == {"model_manifest.json", "rulepack_manifest.json"}
    for name, text in manifests.items():
        assert "\r" not in text and text == render_manifest(__import__("json").loads(text)), name
        assert b"\r\n" not in (ROOT / name).read_bytes(), name


def test_committed_pose_csv_files_stay_crlf_because_git_never_converts_them():
    for name in SCENARIOS:
        assert b"\r\n" in (ROOT / "scenarios" / name / "pose.csv").read_bytes(), name
