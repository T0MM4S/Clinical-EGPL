import pytest

import make_pose_fixture as fx
from make_test_video import make_test_video
from src.classify import classify_fall
from src.extract import extract_pose_sequence

FPS = 10.0
KEYS = {"frame_idx", "timestamp_s", "score", "is_fall"}


def run(tmp_path, frames, fps=FPS):
    p = fx.write_pose_csv(tmp_path / "pose.csv", frames)
    return classify_fall(str(p), fps)


def test_output_schema_and_one_row_per_frame(tmp_path):
    res = run(tmp_path, fx.standing(seconds=2.0))
    assert len(res) == 20
    assert all(set(r) == KEYS for r in res)
    assert [r["frame_idx"] for r in res] == list(range(20))
    assert res[3]["timestamp_s"] == pytest.approx(0.3)
    assert all(isinstance(r["is_fall"], bool) and 0.0 <= r["score"] <= 1.0 for r in res)


def test_clean_fall_is_flagged_only_after_drop_and_ground_time(tmp_path):
    res = run(tmp_path, fx.fall())
    flagged = [r for r in res if r["is_fall"]]
    assert flagged, "a rapid drop followed by lying must be flagged"
    # nothing flagged while still standing (first 1.0 s) or mid-drop
    assert all(not r["is_fall"] for r in res if r["timestamp_s"] < 1.4)
    # flagged persists while the person stays on the ground
    assert res[-1]["is_fall"] is True


def test_slow_lie_down_is_not_a_fall(tmp_path):
    assert not any(r["is_fall"] for r in run(tmp_path, fx.slow_lie_down()))


def test_quick_sit_with_upright_torso_is_not_a_fall(tmp_path):
    assert not any(r["is_fall"] for r in run(tmp_path, fx.quick_sit()))


def test_standing_scores_zero(tmp_path):
    res = run(tmp_path, fx.standing())
    assert all(r["score"] == 0.0 and not r["is_fall"] for r in res)


def test_empty_csv_returns_empty_list(tmp_path):
    zero = tmp_path / "zero.csv"
    zero.write_text("")
    assert classify_fall(str(zero), FPS) == []
    header_only = tmp_path / "header.csv"
    header_only.write_text("frame_idx,landmark_id,x,y,z,visibility\n")
    assert classify_fall(str(header_only), FPS) == []


def test_fully_occluded_clip_never_flags_and_never_crashes(tmp_path):
    frames = fx.with_occluded(fx.fall(), range(len(fx.fall())))
    res = run(tmp_path, frames)
    assert len(res) == len(frames)
    assert all(r["score"] == 0.0 and r["is_fall"] is False for r in res)


def test_low_visibility_garbage_cannot_create_a_false_fall(tmp_path):
    # standing person; a few frames are occluded with wild coordinates (y jumps to 0 then back)
    frames = fx.with_occluded(fx.standing(seconds=5.0), [10, 11, 12, 30], y_garbage=1.0)
    assert not any(r["is_fall"] for r in run(tmp_path, frames))


def test_visibility_below_threshold_is_excluded_from_velocity(tmp_path):
    # a real fall with one mid-drop frame occluded still yields a finite, in-range score
    base = fx.fall()
    frames = fx.with_occluded(base, [11])
    res = run(tmp_path, frames)
    assert res[11]["score"] == 0.0 and res[11]["is_fall"] is False
    assert all(0.0 <= r["score"] <= 1.0 for r in res)


def test_nonpositive_fps_raises(tmp_path):
    p = fx.write_pose_csv(tmp_path / "p.csv", fx.standing(seconds=1.0))
    with pytest.raises(ValueError):
        classify_fall(str(p), 0)
    with pytest.raises(ValueError):
        classify_fall(str(p), -5.0)


def test_is_deterministic(tmp_path):
    p = fx.write_pose_csv(tmp_path / "p.csv", fx.fall())
    assert classify_fall(str(p), FPS) == classify_fall(str(p), FPS)


def test_consumes_task1_extract_csv_schema(tmp_path):
    """Interface check: Task 2 reads exactly what Task 1 writes."""

    class NoPose:
        def detect(self, frame_bgr, timestamp_ms):
            return None

    video = make_test_video(tmp_path / "v.mp4", n_frames=4, blank=True)
    out = tmp_path / "landmarks.csv"
    extract_pose_sequence(str(video), str(out), detector=NoPose())
    res = classify_fall(str(out), FPS)
    assert len(res) == 4 and not any(r["is_fall"] for r in res)


@pytest.mark.parametrize("bad", [float("nan"), float("inf")])
def test_nan_or_infinite_fps_raises(tmp_path, bad):
    p = fx.write_pose_csv(tmp_path / "p.csv", fx.standing(seconds=1.0))
    with pytest.raises(ValueError):
        classify_fall(str(p), bad)


def test_sparse_frame_rate_still_detects_a_fall(tmp_path):
    """At ~3 fps consecutive frames are more than 0.25 s apart; a real fall must not go unseen."""
    res = run(tmp_path, fx.fall(fps=3), fps=3.0)
    assert any(r["is_fall"] for r in res)


def test_sparse_frame_rate_slow_lie_down_is_still_not_a_fall(tmp_path):
    res = run(tmp_path, fx.slow_lie_down(fps=3), fps=3.0)
    assert not any(r["is_fall"] for r in res)
