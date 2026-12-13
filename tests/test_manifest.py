"""Phase 5 Task 3: signed model and rulepack manifests (src/manifest.py)."""
import hashlib
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import src.manifest as mf  # noqa: E402
from src.manifest import (MANIFEST_TIMESTAMP, build_model_manifest, build_rulepack_manifest,  # noqa: E402
                          load_trusted_key_ids, render_manifest, verify_model_manifest,
                          verify_rulepack_manifest, write_manifests)
from src.signing import DevSigner, get_dev_signer, message_for_hash  # noqa: E402

TS = "2026-01-01T00:00:00Z"


@pytest.fixture
def dev_signer():
    return get_dev_signer()


@pytest.fixture
def other_signer():
    return DevSigner(key_id="some-other-key")      # same key material, a key id nobody trusts


def make_fake_model(tmp_path):
    p = tmp_path / "fake.task"
    p.write_bytes(b"fake-model-bytes")
    return p


def make_rules(tmp_path):
    d = tmp_path / "rules"
    d.mkdir()
    (d / "a.yml").write_text("title: A\n")
    (d / "b.yml").write_text("title: B\n")
    return d


def trusted(signer):
    return {signer.key_id}


# ---- model manifest ---------------------------------------------------------------------------------------------

def test_model_manifest_round_trip(tmp_path, dev_signer):
    model = make_fake_model(tmp_path)
    manifest = build_model_manifest(str(model), dev_signer, TS)
    path = tmp_path / "model_manifest.json"
    path.write_text(json.dumps(manifest))
    verify_model_manifest(str(path), str(model), trusted_key_ids=trusted(dev_signer))


def test_model_manifest_signs_the_hex_string_not_the_raw_digest(tmp_path, dev_signer):
    model = make_fake_model(tmp_path)
    m = build_model_manifest(str(model), dev_signer, TS)
    sha = hashlib.sha256(b"fake-model-bytes").hexdigest()
    assert m["sha256"] == sha
    assert dev_signer.verify(message_for_hash(sha), bytes.fromhex(m["signature"]))
    assert not dev_signer.verify(bytes.fromhex(sha), bytes.fromhex(m["signature"]))      # raw digest is the wrong bytes
    assert len(m["signature"]) == 128
    assert set(m) == {"model_path", "sha256", "key_id", "signature", "timestamp"}


def test_model_key_id_and_timestamp_sit_outside_the_signature(tmp_path, dev_signer):
    model = make_fake_model(tmp_path)
    m = build_model_manifest(str(model), dev_signer, TS)
    m["timestamp"] = "2030-05-05T05:05:05Z"
    m["model_path"] = "somewhere/else.task"
    path = tmp_path / "m.json"
    path.write_text(json.dumps(m))
    verify_model_manifest(str(path), str(model), trusted(dev_signer))      # still valid: neither field is signed


def test_verify_rejects_model_and_stale_manifest_rewritten_together(tmp_path, dev_signer):
    model = make_fake_model(tmp_path)
    path = tmp_path / "model_manifest.json"
    path.write_text(json.dumps(build_model_manifest(str(model), dev_signer, TS)))
    # attacker swaps the model AND edits the manifest's sha256 field to match,
    # but cannot produce a valid signature over the new hash without the key
    model.write_bytes(b"malicious-model-bytes")
    tampered = json.loads(path.read_text())
    tampered["sha256"] = hashlib.sha256(model.read_bytes()).hexdigest()
    path.write_text(json.dumps(tampered))
    with pytest.raises(ValueError, match="signature"):
        verify_model_manifest(str(path), str(model), trusted_key_ids=trusted(dev_signer))


def test_verify_rejects_a_swapped_model_with_an_untouched_manifest(tmp_path, dev_signer):
    model = make_fake_model(tmp_path)
    path = tmp_path / "m.json"
    path.write_text(json.dumps(build_model_manifest(str(model), dev_signer, TS)))
    model.write_bytes(b"malicious-model-bytes")
    with pytest.raises(ValueError, match="SHA-256"):
        verify_model_manifest(str(path), str(model), trusted(dev_signer))


def test_verify_rejects_untrusted_key_id(tmp_path, dev_signer, other_signer):
    model = make_fake_model(tmp_path)
    path = tmp_path / "m.json"
    path.write_text(json.dumps(build_model_manifest(str(model), other_signer, TS)))
    with pytest.raises(ValueError, match="key_id"):
        verify_model_manifest(str(path), str(model), trusted_key_ids=trusted(dev_signer))


def test_a_trusted_key_id_with_no_verification_key_fails_closed(tmp_path, dev_signer, other_signer):
    model = make_fake_model(tmp_path)
    path = tmp_path / "m.json"
    path.write_text(json.dumps(build_model_manifest(str(model), other_signer, TS)))
    with pytest.raises(ValueError, match="no verification key"):
        verify_model_manifest(str(path), str(model), trusted_key_ids={"some-other-key"})


def test_verify_rejects_a_missing_or_malformed_model_manifest(tmp_path, dev_signer):
    model = make_fake_model(tmp_path)
    with pytest.raises(ValueError, match="missing"):
        verify_model_manifest(str(tmp_path / "nope.json"), str(model), trusted(dev_signer))
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(ValueError, match="not valid JSON"):
        verify_model_manifest(str(bad), str(model), trusted(dev_signer))
    bad.write_text(json.dumps({"sha256": "x"}))
    with pytest.raises(ValueError, match="wrong fields"):
        verify_model_manifest(str(bad), str(model), trusted(dev_signer))


@pytest.mark.parametrize("signature", ["00" * 64, "zz" * 64, "ab" * 10, ""])
def test_verify_rejects_forged_or_malformed_signatures(tmp_path, dev_signer, signature):
    model = make_fake_model(tmp_path)
    m = build_model_manifest(str(model), dev_signer, TS)
    m["signature"] = signature
    path = tmp_path / "m.json"
    path.write_text(json.dumps(m))
    with pytest.raises(ValueError, match="signature"):
        verify_model_manifest(str(path), str(model), trusted(dev_signer))


def test_verify_rejects_a_missing_model_file(tmp_path, dev_signer):
    model = make_fake_model(tmp_path)
    path = tmp_path / "m.json"
    path.write_text(json.dumps(build_model_manifest(str(model), dev_signer, TS)))
    model.unlink()
    with pytest.raises(ValueError, match="not found"):
        verify_model_manifest(str(path), str(model), trusted(dev_signer))


# ---- rulepack manifest ------------------------------------------------------------------------------------------

def test_rulepack_manifest_round_trip_and_canonical_signing(tmp_path, dev_signer):
    rules = make_rules(tmp_path)
    m = build_rulepack_manifest(str(rules), dev_signer, TS)
    assert [r["filename"] for r in m["rules"]] == ["a.yml", "b.yml"]
    assert set(m) == {"rules", "key_id", "signature", "timestamp"}
    # hash-then-sign over the canonical JSON of the sorted list, exactly src/audit.py::_canonical_json semantics
    canonical = json.dumps(m["rules"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    from src.audit import _canonical_json
    assert _canonical_json(m["rules"]) == canonical
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert dev_signer.verify(message_for_hash(digest), bytes.fromhex(m["signature"]))
    path = tmp_path / "rulepack_manifest.json"
    path.write_text(json.dumps(m))
    verify_rulepack_manifest(str(path), str(rules), trusted(dev_signer))


def test_rulepack_rejects_a_rule_and_manifest_rewritten_together(tmp_path, dev_signer):
    rules = make_rules(tmp_path)
    path = tmp_path / "r.json"
    path.write_text(json.dumps(build_rulepack_manifest(str(rules), dev_signer, TS)))
    (rules / "a.yml").write_text("title: weakened\n")
    forged = json.loads(path.read_text())
    forged["rules"][0]["sha256"] = hashlib.sha256(b"title: weakened\n").hexdigest()
    path.write_text(json.dumps(forged))
    with pytest.raises(ValueError, match="signature"):
        verify_rulepack_manifest(str(path), str(rules), trusted(dev_signer))


def test_rulepack_rejects_changed_deleted_and_unlisted_rule_files(tmp_path, dev_signer):
    rules = make_rules(tmp_path)
    path = tmp_path / "r.json"
    path.write_text(json.dumps(build_rulepack_manifest(str(rules), dev_signer, TS)))
    (rules / "a.yml").write_text("title: changed\n")
    with pytest.raises(ValueError, match=r"a\.yml SHA-256"):
        verify_rulepack_manifest(str(path), str(rules), trusted(dev_signer))
    (rules / "a.yml").write_text("title: A\n")
    (rules / "b.yml").unlink()
    with pytest.raises(ValueError, match=r"b\.yml is listed .* missing"):
        verify_rulepack_manifest(str(path), str(rules), trusted(dev_signer))
    (rules / "b.yml").write_text("title: B\n")
    (rules / "evil.yml").write_text("title: injected\n")
    with pytest.raises(ValueError, match=r"evil\.yml is not listed"):
        verify_rulepack_manifest(str(path), str(rules), trusted(dev_signer))
    (rules / "evil.yml").unlink()
    (rules / "sub").mkdir()
    (rules / "sub" / "nested.yaml").write_text("title: nested\n")
    with pytest.raises(ValueError, match="nested.yaml is not listed"):
        verify_rulepack_manifest(str(path), str(rules), trusted(dev_signer))


def test_rulepack_verifies_when_rule_files_have_crlf_line_endings_but_still_fails_on_content(tmp_path, dev_signer):
    # A Windows or autocrlf checkout turns every rule file's LF into CRLF. Bytes differ, content does not.
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.yml").write_bytes(b"title: A\nlevel: low\n")
    (rules / "b.yml").write_bytes(b"title: B\ndetection:\n  x: 1\n")
    path = tmp_path / "r.json"
    path.write_text(json.dumps(build_rulepack_manifest(str(rules), dev_signer, TS)))
    for f in rules.glob("*.yml"):
        f.write_bytes(f.read_bytes().replace(b"\n", b"\r\n"))
    assert b"\r\n" in (rules / "a.yml").read_bytes()
    verify_rulepack_manifest(str(path), str(rules), trusted(dev_signer))               # passes: line endings only
    # a manifest BUILT from the CRLF copy is the same manifest, so either checkout can build or verify
    assert build_rulepack_manifest(str(rules), dev_signer, TS)["rules"] == json.loads(path.read_text())["rules"]
    # and any real content change inside a CRLF file still fails closed
    (rules / "a.yml").write_bytes(b"title: A\r\nlevel: critical\r\n")
    with pytest.raises(ValueError, match=r"a\.yml SHA-256"):
        verify_rulepack_manifest(str(path), str(rules), trusted(dev_signer))
    # a lone CR or a missing final newline is a content change, not a line-ending convention
    (rules / "a.yml").write_bytes(b"title: A\rlevel: low\r")
    with pytest.raises(ValueError, match=r"a\.yml SHA-256"):
        verify_rulepack_manifest(str(path), str(rules), trusted(dev_signer))


def test_model_manifest_still_hashes_raw_bytes_so_crlf_pairs_are_never_normalised(tmp_path, dev_signer):
    # The model is binary and may legitimately contain 0D 0A; it must hash exactly as stored.
    model = tmp_path / "fake.task"
    model.write_bytes(b"\x00\x01line\r\nbreak\x02")
    m = build_model_manifest(str(model), dev_signer, TS)
    assert m["sha256"] == hashlib.sha256(b"\x00\x01line\r\nbreak\x02").hexdigest()
    path = tmp_path / "m.json"
    path.write_text(json.dumps(m))
    verify_model_manifest(str(path), str(model), trusted(dev_signer))
    model.write_bytes(b"\x00\x01line\nbreak\x02")                                   # one CRLF turned into LF
    with pytest.raises(ValueError, match="SHA-256 does not match"):
        verify_model_manifest(str(path), str(model), trusted(dev_signer))


def test_rulepack_rejects_untrusted_key_missing_manifest_and_bad_shape(tmp_path, dev_signer, other_signer):
    rules = make_rules(tmp_path)
    path = tmp_path / "r.json"
    path.write_text(json.dumps(build_rulepack_manifest(str(rules), other_signer, TS)))
    with pytest.raises(ValueError, match="key_id"):
        verify_rulepack_manifest(str(path), str(rules), trusted(dev_signer))
    with pytest.raises(ValueError, match="missing"):
        verify_rulepack_manifest(str(tmp_path / "nope.json"), str(rules), trusted(dev_signer))
    path.write_text(json.dumps({"rules": "x", "key_id": "k", "signature": "s", "timestamp": "t"}))
    with pytest.raises(ValueError, match="list of"):
        verify_rulepack_manifest(str(path), str(rules), {"k"})


def test_rulepack_listing_is_sorted_and_independent_of_creation_order(tmp_path, dev_signer):
    one, two = tmp_path / "one", tmp_path / "two"
    for d, order in ((one, ("b.yml", "a.yml")), (two, ("a.yml", "b.yml"))):
        d.mkdir()
        for n in order:
            (d / n).write_text(f"title: {n}\n")
    assert build_rulepack_manifest(str(one), dev_signer, TS) == build_rulepack_manifest(str(two), dev_signer, TS)


# ---- trust file -------------------------------------------------------------------------------------------------

def test_trust_file_loads_a_set_and_fails_closed(tmp_path):
    assert load_trusted_key_ids() == {"dev-ec-p256-01"}
    for body in ("", "{", "[]", '{"trusted_key_ids": []}', '{"trusted_key_ids": [1]}', '{"trusted_key_ids": "x"}', '{}'):
        p = tmp_path / "t.json"
        p.write_text(body)
        with pytest.raises(ValueError, match="trust file"):
            load_trusted_key_ids(p)
    with pytest.raises(ValueError, match="trust file"):
        load_trusted_key_ids(tmp_path / "missing.json")


# ---- the committed artifacts ------------------------------------------------------------------------------------

def test_committed_manifests_match_a_fresh_build():
    """Same discipline as test_committed_checkpoints_match_a_fresh_export: an edited model or rule without a
    regenerated manifest must fail here, and regenerating (python scripts/build_manifests.py) must fix it."""
    fresh = write_manifests(ROOT)
    for name, text in fresh.items():
        assert (ROOT / name).read_text(encoding="utf-8") == text, f"{name} is stale: run python scripts/build_manifests.py"
    assert json.loads(fresh["model_manifest.json"])["timestamp"] == MANIFEST_TIMESTAMP


def test_drift_check_catches_an_edited_rule_in_a_copy(tmp_path):
    copy = tmp_path / "detection-rules"
    shutil.copytree(ROOT / "detection-rules", copy)
    victim = sorted(copy.glob("*.yml"))[0]
    victim.write_text(victim.read_text() + "\n# edited\n")
    fresh = render_manifest(build_rulepack_manifest(str(copy), get_dev_signer(), MANIFEST_TIMESTAMP))
    assert fresh != (ROOT / "rulepack_manifest.json").read_text(encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256"):
        verify_rulepack_manifest(str(ROOT / "rulepack_manifest.json"), str(copy), load_trusted_key_ids())


def test_committed_manifests_verify_against_the_real_files():
    verify_model_manifest(str(ROOT / "model_manifest.json"), str(ROOT / "models" / "pose_landmarker_lite.task"),
                          load_trusted_key_ids())
    verify_rulepack_manifest(str(ROOT / "rulepack_manifest.json"), str(ROOT / "detection-rules"), load_trusted_key_ids())


def test_manifests_contain_no_absolute_paths_or_wall_clock():
    text = (ROOT / "model_manifest.json").read_text() + (ROOT / "rulepack_manifest.json").read_text()
    assert str(ROOT) not in text and "/home/" not in text
    assert json.loads((ROOT / "model_manifest.json").read_text())["model_path"] == "models/pose_landmarker_lite.task"


# ---- wiring: real paths verify, synthetic and custom paths do not ------------------------------------------------

def test_run_sigma_rules_verifies_the_real_rule_pack_before_loading(tmp_path, monkeypatch):
    import src.detect as detect
    from src.audit import log_access_event
    rules = tmp_path / "detection-rules"
    shutil.copytree(ROOT / "detection-rules", rules)
    (rules / "off_ward_access.yml").write_text("title: swapped\n")
    monkeypatch.setattr(detect, "REAL_RULES_DIR", rules)           # make the copy "the shipped directory"
    log = tmp_path / "l.jsonl"
    log_access_event(str(log), "e1", "u-1", "nurse", "ICU", "ICU-01", "view_alert", "alert:x", timestamp="2026-01-12T09:00:00Z")
    with pytest.raises(ValueError, match="SHA-256"):
        detect.run_sigma_rules(str(log), str(rules))


def test_run_sigma_rules_checks_a_custom_dir_only_when_a_manifest_is_named(tmp_path, dev_signer):
    from src.audit import log_access_event
    from src.detect import run_sigma_rules
    rules = tmp_path / "r"
    shutil.copytree(ROOT / "detection-rules", rules)
    log = tmp_path / "l.jsonl"
    log_access_event(str(log), "e1", "u-1", "nurse", "ICU", "ICU-01", "view_alert", "alert:x", timestamp="2026-01-12T09:00:00Z")
    assert run_sigma_rules(str(log), str(rules)) == []                          # no manifest named: not checked
    with pytest.raises(ValueError, match="missing"):
        run_sigma_rules(str(log), str(rules), manifest_path=str(tmp_path / "none.json"))
    run_sigma_rules(str(log), str(rules), manifest_path=str(ROOT / "rulepack_manifest.json"))
    (rules / "off_ward_access.yml").write_text("title: swapped\n")
    with pytest.raises(ValueError, match="SHA-256"):
        run_sigma_rules(str(log), str(rules), manifest_path=str(ROOT / "rulepack_manifest.json"))


def test_detector_verifies_the_manifest_for_the_shipped_model(tmp_path, monkeypatch, dev_signer):
    import src.extract as ex
    fake = make_fake_model(tmp_path)
    manifest = tmp_path / "model_manifest.json"
    manifest.write_text(json.dumps(build_model_manifest(str(fake), dev_signer, TS)))
    monkeypatch.setattr(ex, "MODEL_PATH", fake)
    monkeypatch.setattr(mf, "MODEL_MANIFEST_PATH", manifest)
    # a validly signed manifest for a file that is not the pinned model: the two pins disagree, so fail closed
    with pytest.raises(ValueError, match="pinned MODEL_SHA256"):
        ex.PoseLandmarkerDetector()
    # the shipped model with a forged manifest signature fails before the model is read
    real = json.loads((ROOT / "model_manifest.json").read_text())
    real["signature"] = "00" * 64
    manifest.write_text(json.dumps(real))
    monkeypatch.setattr(ex, "MODEL_PATH", ROOT / "models" / "pose_landmarker_lite.task")
    with pytest.raises(ValueError, match="signature"):
        ex.PoseLandmarkerDetector()
    manifest.unlink()
    with pytest.raises(ValueError, match="missing"):
        ex.PoseLandmarkerDetector()


def test_synthetic_extraction_with_an_injected_detector_needs_no_manifest(tmp_path, monkeypatch):
    import src.extract as ex
    monkeypatch.setattr(mf, "MODEL_MANIFEST_PATH", tmp_path / "does-not-exist.json")
    monkeypatch.setattr(mf, "TRUST_PATH", tmp_path / "also-missing.json")
    from tests.test_extract import make_test_video

    class Still:
        def detect(self, frame_bgr, timestamp_ms):
            return [(0.5, 0.5, 0.0, 0.9)] * 33

    video = make_test_video(tmp_path / "clip.mp4", n_frames=2)
    out = tmp_path / "out.csv"
    ex.extract_pose_sequence(str(video), str(out), detector=Still())
    assert out.exists()
