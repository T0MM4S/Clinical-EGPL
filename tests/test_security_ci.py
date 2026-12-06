"""Phase 2 Task 6: security CI, model tracking and doc consistency."""
import hashlib
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from src.extract import MODEL_PATH, MODEL_SHA256
from src.rule_catalog import load_catalog

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "security-ci.yml"
SCAN = ROOT / "scripts" / "scan_forbidden.sh"
WORD = "zzforbiddenzz"


def workflow():
    return yaml.safe_load(WORKFLOW.read_text())


def run_text():
    return "\n".join(s.get("run", "") for s in workflow()["jobs"]["security"]["steps"])


# ---- workflow ----

def test_workflow_pins_python_313_and_runs_all_checks():
    wf = workflow()
    steps = wf["jobs"]["security"]["steps"]
    setup = next(s for s in steps if str(s.get("uses", "")).startswith("actions/setup-python"))
    assert str(setup["with"]["python-version"]) == "3.13"
    text = run_text()
    assert "pytest" in text
    assert "bandit -r src -ll" in text                       # medium severity and above
    assert "pip-audit -r requirements.txt" in text
    assert "scripts/scan_forbidden.sh" in text


def test_checkout_fetches_full_history_for_the_history_scan():
    checkout = next(s for s in workflow()["jobs"]["security"]["steps"]
                    if str(s.get("uses", "")).startswith("actions/checkout"))
    assert checkout["with"]["fetch-depth"] == 0


def test_forbidden_names_come_from_a_secret_or_variable_never_the_file():
    text = WORKFLOW.read_text()
    assert re.search(r"\$\{\{[^}]*(secrets|vars)\.FORBIDDEN_NAMES[^}]*\}\}", text)
    assert not re.search(r"FORBIDDEN_NAMES:\s*['\"]?[A-Za-z]", text)   # no literal value after the key


def test_no_pip_audit_ignore_list_is_committed_because_the_pins_are_clean():
    assert "--ignore-vuln" not in run_text()          # comments may explain the policy; commands must not use it


# ---- dev requirements ----

def test_dev_requirements_pin_exact_versions_and_agree_with_runtime_pins():
    dev = [l.strip() for l in (ROOT / "requirements-dev.txt").read_text().splitlines()
           if l.strip() and not l.startswith("#")]
    assert all(re.fullmatch(r"[A-Za-z0-9_.\-]+==[0-9][A-Za-z0-9.\-]*", l) for l in dev), dev
    names = {l.split("==")[0].lower() for l in dev}
    assert {"bandit", "pip-audit", "pytest-cov"} <= names
    runtime = (ROOT / "requirements.txt").read_text()
    for line in dev:
        name = line.split("==")[0]
        for r in runtime.splitlines():
            if r.lower().startswith(name.lower() + "=="):
                assert r.strip() == line


# ---- model tracking ----

def test_model_is_committed_and_matches_the_pin():
    assert MODEL_PATH.is_file()
    assert hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest() == MODEL_SHA256
    if (ROOT / ".git").exists():
        tracked = subprocess.run(["git", "ls-files", "models/pose_landmarker_lite.task"], cwd=ROOT,
                                 capture_output=True, text=True).stdout.strip()
        assert tracked == "models/pose_landmarker_lite.task"


def test_readme_and_gitignore_agree_with_the_committed_model():
    readme = (ROOT / "models" / "README.md").read_text().lower()
    assert "not committed" not in readme and "committed" in readme
    assert MODEL_SHA256 in readme
    ignored = (ROOT / ".gitignore").read_text()
    assert ".task" not in ignored and "models/" not in ignored


# ---- forbidden-name scan ----

def git(cwd, *args, env=None):
    base = {"GIT_AUTHOR_NAME": "A", "GIT_AUTHOR_EMAIL": "a@x.test", "GIT_COMMITTER_NAME": "A",
            "GIT_COMMITTER_EMAIL": "a@x.test", "PATH": os.environ["PATH"], "HOME": str(cwd)}
    base.update(env or {})
    return subprocess.run(["git", *args], cwd=cwd, env=base, check=True, capture_output=True, text=True)


def scan(cwd, names=WORD):
    return subprocess.run(["bash", str(SCAN)], cwd=cwd, capture_output=True, text=True,
                          env={"PATH": os.environ["PATH"], "HOME": str(cwd), "FORBIDDEN_NAMES": names})


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q")
    (tmp_path / "a.txt").write_text("clean\n")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "clean start")
    return tmp_path


def test_scan_passes_on_a_clean_repo(repo):
    assert scan(repo).returncode == 0


def test_scan_finds_a_name_in_a_tracked_file_without_printing_it(repo):
    (repo / "a.txt").write_text(f"hello {WORD.upper()}\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "edit")
    r = scan(repo)
    assert r.returncode == 1 and "a.txt" in r.stdout
    assert WORD not in (r.stdout + r.stderr).lower()


def test_scan_finds_a_name_in_a_tracked_file_name(repo):
    (repo / f"{WORD}.md").write_text("x\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "add")
    assert scan(repo).returncode == 1


def test_scan_finds_a_name_in_a_commit_message_even_on_another_branch(repo):
    git(repo, "checkout", "-q", "-b", "side")
    git(repo, "commit", "-q", "--allow-empty", "-m", f"about {WORD}")
    git(repo, "checkout", "-q", "-")
    r = scan(repo)
    assert r.returncode == 1 and WORD not in (r.stdout + r.stderr).lower()


def test_scan_finds_a_name_in_author_and_committer_fields(repo):
    git(repo, "commit", "-q", "--allow-empty", "-m", "fine", env={"GIT_AUTHOR_NAME": WORD})
    assert scan(repo).returncode == 1
    git(repo, "reset", "-q", "--hard", "HEAD~1")
    git(repo, "commit", "-q", "--allow-empty", "-m", "fine", env={"GIT_COMMITTER_EMAIL": f"x@{WORD}.test"})
    assert scan(repo).returncode == 1


def test_scan_accepts_comma_separated_names(repo):
    (repo / "a.txt").write_text(f"{WORD}\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "edit")
    assert scan(repo, f"nothing-here, {WORD}").returncode == 1


def test_scan_fails_closed_when_the_list_is_empty(repo):
    assert scan(repo, "").returncode == 2
    assert scan(repo, " , ,\n").returncode == 2


# ---- threat model <-> catalog <-> repo ----

def test_threat_model_mentions_every_catalogued_rule_with_its_file_and_mitre_id():
    doc = (ROOT / "docs" / "THREAT_MODEL.md").read_text()
    for title, e in load_catalog().items():
        assert title in doc and e["file"] in doc and e["mitre_id"] in doc, title
        assert (ROOT / "detection-rules" / e["file"]).is_file()


def test_every_code_reference_in_the_threat_model_exists():
    doc = (ROOT / "docs" / "THREAT_MODEL.md").read_text()
    for path, func in re.findall(r"`(src/\w+\.py)::(\w+)`", doc):
        assert re.search(rf"\bdef {func}\b", (ROOT / path).read_text()), (path, func)
    for rel in re.findall(r"`(\.github/workflows/[\w\-.]+|requirements-dev\.txt)`", doc):
        assert (ROOT / rel).exists(), rel


def test_threat_model_states_the_tamper_scope_and_genesis_and_exemption():
    doc = (ROOT / "docs" / "THREAT_MODEL.md").read_text()
    assert '"0" * 64' in doc
    assert "recomputing the chain" in doc and "trailing record" in doc
    assert ("Only `charge_nurse` is exempt from `off_ward_access.yml`; every other role "
            "(nurse, physician, virtual_sitter, secops_admin) is subject to it.") in doc


def test_workflow_installs_the_system_libraries_mediapipe_needs_before_running_tests():
    """The runner image has no libEGL; importing mediapipe fails with 'libEGL.so.1: cannot open shared object file'."""
    steps = workflow()["jobs"]["security"]["steps"]
    runs = [s.get("run", "") for s in steps]
    apt = next(i for i, r in enumerate(runs) if "apt-get install" in r)
    tests = next(i for i, r in enumerate(runs) if "pytest" in r)
    assert apt < tests
    assert "libegl1" in runs[apt] and "libgles2" in runs[apt]
    assert "apt-get update" in runs[apt]
