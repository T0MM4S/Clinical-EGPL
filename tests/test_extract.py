import os
import pandas as pd
import pytest

from make_test_video import make_test_video
from src.extract import MODEL_SHA256, extract_pose_sequence

COLUMNS = ["frame_idx", "landmark_id", "x", "y", "z", "visibility"]


class NoPoseDetector:
    """Stub detector: never finds a person."""

    def detect(self, frame_bgr, timestamp_ms):
        return None


class FixedPoseDetector:
    """Stub detector: always returns 33 landmarks and keeps no reference to the frame."""

    def __init__(self):
        self.timestamps = []

    def detect(self, frame_bgr, timestamp_ms):
        self.timestamps.append(timestamp_ms)
        return [(0.5, 0.5, 0.0, 0.9)] * 33


# ---- the plan's three tests, against the real model ----

def test_extract_writes_only_landmarks_not_frames(tmp_path):
    video_path = make_test_video(tmp_path / "clip.mp4", n_frames=3)
    output_path = tmp_path / "landmarks.csv"
    extract_pose_sequence(str(video_path), str(output_path))
    assert output_path.exists()
    df = pd.read_csv(output_path)
    assert list(df.columns) == COLUMNS
    assert set(tmp_path.iterdir()) == {video_path, output_path}


def test_extract_missing_video_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        extract_pose_sequence(str(tmp_path / "missing.mp4"), str(tmp_path / "out.csv"))
    assert not (tmp_path / "out.csv").exists()


def test_extract_handles_undetectable_frame(tmp_path):
    video_path = make_test_video(tmp_path / "blank.mp4", n_frames=2, blank=True)
    output_path = tmp_path / "landmarks.csv"
    extract_pose_sequence(str(video_path), str(output_path))
    df = pd.read_csv(output_path)
    assert df["visibility"].le(0.1).all()


# ---- same behaviors, model-independent, via the detector seam ----

def test_stub_detected_pose_writes_33_rows_per_frame_and_nothing_else(tmp_path):
    video_path = make_test_video(tmp_path / "clip.mp4", n_frames=3)
    output_path = tmp_path / "landmarks.csv"
    extract_pose_sequence(str(video_path), str(output_path), detector=FixedPoseDetector())
    df = pd.read_csv(output_path)
    assert list(df.columns) == COLUMNS
    assert len(df) == 3 * 33
    assert sorted(df["landmark_id"].unique()) == list(range(33))
    assert set(os.listdir(tmp_path)) == {"clip.mp4", "landmarks.csv"}


def test_stub_no_pose_writes_zero_visibility_rows(tmp_path):
    video_path = make_test_video(tmp_path / "blank.mp4", n_frames=2, blank=True)
    output_path = tmp_path / "landmarks.csv"
    extract_pose_sequence(str(video_path), str(output_path), detector=NoPoseDetector())
    df = pd.read_csv(output_path)
    assert len(df) == 2 * 33
    assert df["visibility"].eq(0.0).all()


def test_unreadable_video_raises_and_writes_no_output(tmp_path):
    bad = tmp_path / "notvideo.mp4"
    bad.write_bytes(b"this is not a video")
    out = tmp_path / "out.csv"
    with pytest.raises(ValueError):
        extract_pose_sequence(str(bad), str(out), detector=NoPoseDetector())
    assert not out.exists()


def test_tampered_model_raises_value_error_and_writes_no_output(tmp_path):
    video_path = make_test_video(tmp_path / "clip.mp4", n_frames=2)
    fake_model = tmp_path / "fake.task"
    fake_model.write_bytes(b"not the real model")
    out = tmp_path / "out.csv"
    with pytest.raises(ValueError, match="SHA-256"):
        extract_pose_sequence(str(video_path), str(out), model_path=str(fake_model))
    assert not out.exists()


def test_real_model_file_matches_pinned_hash():
    import hashlib
    from src.extract import MODEL_PATH
    assert hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest() == MODEL_SHA256


def test_video_mode_timestamps_strictly_increase(tmp_path):
    video_path = make_test_video(tmp_path / "clip.mp4", n_frames=5)
    detector = FixedPoseDetector()
    extract_pose_sequence(str(video_path), str(tmp_path / "o.csv"), detector=detector)
    ts = detector.timestamps
    assert len(ts) == 5
    assert all(b > a for a, b in zip(ts, ts[1:]))


# ---- Phase 2 Task 2: model integrity and extract hardening ----

import hashlib
import math


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_verify_model_digest_accepts_matching_file(tmp_path):
    from src.extract import verify_model_digest
    f = tmp_path / "m.task"
    f.write_bytes(b"abc")
    assert verify_model_digest(str(f), _sha(b"abc")) is None


def test_verify_model_digest_missing_file_raises_file_not_found(tmp_path):
    from src.extract import verify_model_digest
    with pytest.raises(FileNotFoundError):
        verify_model_digest(str(tmp_path / "nope.task"), _sha(b"abc"))


def test_verify_model_digest_mismatch_names_expected_and_actual(tmp_path):
    from src.extract import verify_model_digest
    f = tmp_path / "m.task"
    f.write_bytes(b"abc")
    expected = _sha(b"something else")
    with pytest.raises(ValueError) as exc:
        verify_model_digest(str(f), expected)
    assert expected in str(exc.value) and _sha(b"abc") in str(exc.value)


def test_verify_model_is_gone_so_there_is_one_verifier():
    import src.extract as ex
    assert not hasattr(ex, "verify_model")


def test_detector_resolves_model_path_at_call_time(tmp_path, monkeypatch):
    from src.extract import PoseLandmarkerDetector
    fake = tmp_path / "fake.task"
    fake.write_bytes(b"not the real model")
    monkeypatch.setattr("src.extract.MODEL_PATH", fake)
    with pytest.raises(ValueError, match="SHA-256"):
        PoseLandmarkerDetector()


def test_detector_loads_verified_bytes_not_the_path(tmp_path, monkeypatch):
    """Fail closed AND close the check/load gap: the landmarker is built from the bytes that were hashed."""
    import src.extract as ex
    seen = {}

    class FakeOptions:
        def __init__(self, base_options, running_mode, num_poses):
            seen["base"] = base_options

    class FakeLandmarker:
        @staticmethod
        def create_from_options(options):
            return object()

    from mediapipe.tasks.python import vision
    monkeypatch.setattr(vision, "PoseLandmarkerOptions", FakeOptions)
    monkeypatch.setattr(vision, "PoseLandmarker", FakeLandmarker)
    ex.PoseLandmarkerDetector()
    base = seen["base"]
    assert base.model_asset_path is None
    assert hashlib.sha256(base.model_asset_buffer).hexdigest() == MODEL_SHA256


def test_nan_landmarks_become_zero_visibility_rows(tmp_path):
    class NanDetector:
        def detect(self, frame_bgr, timestamp_ms):
            return [(float("nan"), 0.5, 0.0, 0.9)] + [(0.5, 0.5, 0.0, 0.9)] * 32

    video = make_test_video(tmp_path / "c.mp4", n_frames=2)
    out = tmp_path / "o.csv"
    extract_pose_sequence(str(video), str(out), detector=NanDetector())
    df = pd.read_csv(out)
    assert df[["x", "y", "z", "visibility"]].map(math.isfinite).all().all()
    assert df["visibility"].eq(0.0).all()


def test_failure_removes_a_preexisting_output_file(tmp_path):
    out = tmp_path / "o.csv"
    out.write_text("stale,data\n")
    with pytest.raises(FileNotFoundError):
        extract_pose_sequence(str(tmp_path / "missing.mp4"), str(out), detector=NoPoseDetector())
    assert not out.exists()


def test_failure_in_detector_removes_preexisting_output_and_temp(tmp_path):
    class Boom:
        def detect(self, frame_bgr, timestamp_ms):
            raise RuntimeError("boom")

    video = make_test_video(tmp_path / "c.mp4", n_frames=2)
    out = tmp_path / "o.csv"
    out.write_text("stale\n")
    with pytest.raises(RuntimeError):
        extract_pose_sequence(str(video), str(out), detector=Boom())
    assert set(os.listdir(tmp_path)) == {"c.mp4"}


def test_truncated_video_is_an_error_not_a_short_success(tmp_path):
    """A read that stops early must not be reported as a complete extraction."""
    from unittest import mock
    import cv2 as _cv2
    video = make_test_video(tmp_path / "c.mp4", n_frames=6)
    out = tmp_path / "o.csv"
    real = _cv2.VideoCapture

    class Flaky:
        def __init__(self, p):
            self._c = real(p)
            self._n = 0

        def isOpened(self):
            return self._c.isOpened()

        def get(self, prop):
            return self._c.get(prop)

        def read(self):
            self._n += 1
            if self._n > 3:
                return False, None
            return self._c.read()

        def release(self):
            self._c.release()

    with mock.patch("src.extract.cv2.VideoCapture", Flaky):
        with pytest.raises(ValueError, match="truncated|expected"):
            extract_pose_sequence(str(video), str(out), detector=NoPoseDetector())
    assert not out.exists()
