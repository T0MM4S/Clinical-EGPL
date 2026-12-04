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
