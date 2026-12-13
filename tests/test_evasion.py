"""Evasion tests: do the sensor and access rules survive inputs built to slip past them?

The generators live in tests/fixtures/evasion. Outcomes asserted here were each pinned from a real run of the
full pipeline (see the comment on every outcome test); none was assumed in advance.
"""
import sys
from datetime import timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

import evasion  # noqa: E402
from evasion import (break_glass_threshold, generate_jittered_replay,  # noqa: E402
                     generate_near_miss_break_glass, generate_sub_threshold_drops)
from src.audit import BASE_DAY, EDGE_ACTOR, EDGE_ROLE, SYSTEM_ROOM, SYSTEM_WARD, log_access_event  # noqa: E402
from src.detect import run_sigma_rules  # noqa: E402
from src.extract import (FREEZE_MIN_FRAMES, VISIBILITY_COLLAPSE_MIN_FRAMES, sensor_flags)  # noqa: E402

FPS = 10
RULES = ROOT / "detection-rules"


def frozen_base(n=60, vis=0.9):
    """n frames, every one identical: a perfectly frozen feed, in key_frames() shape."""
    return [{"frame_idx": i, "hip": {"x": 0.5, "y": 0.6}, "shoulder": {"x": 0.5, "y": 0.3}, "visibility": vis}
            for i in range(n)]


def live_base(n=200, vis=0.9):
    """n frames of a live, slowly moving person at full visibility."""
    return [{"frame_idx": i, "hip": {"x": round(0.5 + 0.0007 * i, 4), "y": 0.6},
             "shoulder": {"x": round(0.5 + 0.0005 * i, 4), "y": 0.3}, "visibility": vis} for i in range(n)]


def longest_run(flags):
    best = cur = 0
    for f in flags:
        cur = cur + 1 if f else 0
        best = max(best, cur)
    return best


def longest_identical_run(frames):
    same = [i > 0 and frames[i - 1]["hip"] == frames[i]["hip"] and frames[i - 1]["shoulder"] == frames[i]["shoulder"]
            for i in range(len(frames))]
    return longest_run(same) + 1 if any(same) else 1


def run_full_pipeline_on(tmp_path, frames=None, log_path=None) -> dict:
    """Pose frames go sensor_flags -> sensor events in a signed log -> the real Sigma rules; a log goes straight
    to the real rules. Returns the flags (pose only) and the titles of the rules that fired."""
    flags = None
    if frames is not None:
        flags = sensor_flags(frames)
        log_path = tmp_path / "pose_run.jsonl"
        log_path.unlink(missing_ok=True)
        log_access_event(str(log_path), "evt-baseline", "u-nurse-01", "nurse", "ICU", "ICU-03", "view_pose",
                         "pose:ICU-03", timestamp=BASE_DAY + timedelta(hours=9))
        for kind in ("camera_freeze", "visibility_collapse"):
            for n, ep in enumerate(flags[kind], start=1):
                when = BASE_DAY + timedelta(hours=9, seconds=1 + ep["start_frame"] / FPS)
                log_access_event(str(log_path), f"evt-sensor-{kind}-{n:02d}", EDGE_ACTOR, EDGE_ROLE, SYSTEM_WARD,
                                 SYSTEM_ROOM, kind, f"frames:{ep['start_frame']}-{ep['end_frame']}", timestamp=when)
    fired = sorted({m["rule_title"] for m in run_sigma_rules(str(log_path), str(RULES))})
    return {
        "flags": flags, "fired": fired,
        "camera_freeze_replay_fired": "Repeated Camera Freeze Suggests Replayed Feed" in fired,
        "sensor_blinding_fired": "Repeated Visibility Collapse Suggests Sensor Blinding" in fired,
        "break_glass_abuse_fired": "Repeated Break-Glass Access By One Account" in fired,
    }


# ---- generators: deterministic, well-formed, and honest about their inputs -------------------------------------

def test_jittered_replay_is_deterministic():
    base = frozen_base()
    a = generate_jittered_replay(base, jitter_px=2.0, seed=7)
    assert a == generate_jittered_replay(base, jitter_px=2.0, seed=7)
    assert generate_jittered_replay(base, jitter_px=2.0, seed=8) != a


def test_jittered_replay_stays_within_the_jitter_and_keeps_frame_idx_and_visibility():
    base = frozen_base()
    out = generate_jittered_replay(base, seed=3, jitter_px=2.0, frame_width_px=640)
    amp = 2.0 / 640 + 1e-4                                   # plus one rounding step
    assert [f["frame_idx"] for f in out] == [f["frame_idx"] for f in base]
    assert all(o["visibility"] == b["visibility"] for o, b in zip(out, base))
    for o, b in zip(out, base):
        for part in ("hip", "shoulder"):
            for axis in ("x", "y"):
                assert abs(o[part][axis] - b[part][axis]) <= amp
                assert o[part][axis] == round(o[part][axis], 4)
    assert base == frozen_base()                             # the input is never mutated


def test_sub_threshold_drops_is_deterministic():
    base = live_base()
    a = generate_sub_threshold_drops(base, seed=5, drop_fraction=0.3)
    assert a == generate_sub_threshold_drops(base, seed=5, drop_fraction=0.3)
    assert generate_sub_threshold_drops(base, seed=6, drop_fraction=0.3) != a


def test_sub_threshold_drops_bursts_stay_below_the_collapse_run_length():
    base = live_base()
    out = generate_sub_threshold_drops(base, seed=5, drop_fraction=0.3)
    assert [f["frame_idx"] for f in out] == list(range(len(base)))          # nothing removed
    zeros = [f["visibility"] == 0.0 for f in out]
    assert longest_run(zeros) <= VISIBILITY_COLLAPSE_MIN_FRAMES - 1
    assert 0.25 <= sum(zeros) / len(zeros) <= 0.35                           # "about" the requested fraction
    assert all(o["visibility"] == b["visibility"] for o, b, z in zip(out, base, zeros) if not z)
    assert base == live_base()


def test_sub_threshold_drops_rejects_nonsense():
    with pytest.raises(ValueError):
        generate_sub_threshold_drops(live_base(), seed=1, drop_fraction=1.5)
    with pytest.raises(ValueError):
        generate_sub_threshold_drops(live_base(), seed=1, drop_fraction=0.1, max_burst=0)


def test_near_miss_break_glass_is_deterministic_and_the_chain_is_valid(tmp_path):
    from src.audit import verify_audit_chain
    a, b, c = tmp_path / "a.jsonl", tmp_path / "b.jsonl", tmp_path / "c.jsonl"
    generate_near_miss_break_glass(a, seed=2, count=4, spacing_seconds=300)
    generate_near_miss_break_glass(b, seed=2, count=4, spacing_seconds=300)
    generate_near_miss_break_glass(c, seed=3, count=4, spacing_seconds=300)
    assert a.read_text() == b.read_text() != c.read_text()
    st = verify_audit_chain(str(a))
    assert st["valid"] is True and st["verified_count"] == 4
    assert [__import__("json").loads(x)["actor_id"] for x in a.read_text().splitlines()] == ["u-doc-01"] * 4


def test_the_break_glass_threshold_is_read_from_the_rule_file():
    count, seconds = break_glass_threshold()
    assert (count, seconds) == (5, 3600)          # today's rule; the fixture reads it rather than copying it
    assert evasion.BREAK_GLASS_RULE.name == "break_glass_abuse.yml"


# ---- outcomes: each pinned from a real run of the real pipeline (probe output kept for docs/PHASE5.md) ---------

def three_frozen_episodes():
    """Three exactly-frozen episodes of 20 frames with 5 live frames between: the camera_freeze fixture's shape."""
    frames = []
    for k in range(3):
        frames += frozen_base(20) + [dict(f, hip={"x": round(0.5 + 0.01 * (j + 1), 4), "y": 0.6})
                                     for j, f in enumerate(live_base(5))]
    for i, f in enumerate(frames):
        f["frame_idx"] = i
    return frames


def test_control_exact_freeze_is_caught(tmp_path):
    # Pinned from a real run: three exactly identical 20-frame runs give 3 camera_freeze episodes and the rule fires.
    r = run_full_pipeline_on(tmp_path, frames=three_frozen_episodes())
    assert len(r["flags"]["camera_freeze"]) == 3
    assert r["camera_freeze_replay_fired"] is True


@pytest.mark.parametrize("seed", [7, 8, 9])
def test_jittered_replay_outcome_is_pinned_from_a_real_run(tmp_path, seed):
    # Pinned from a real run (seeds 7, 8, 9, jitter 2 px on a 640 px frame): EVADES. The longest run of identical
    # frames fell from 20 to 1, sensor_flags found 0 camera_freeze episodes, and no rule fired.
    base = three_frozen_episodes()
    out = generate_jittered_replay(base, seed=seed, jitter_px=2.0)
    r = run_full_pipeline_on(tmp_path, frames=out)
    assert longest_identical_run(base) == 20 and longest_identical_run(out) == 1
    assert r["flags"]["camera_freeze"] == []
    assert r["fired"] == [] and r["camera_freeze_replay_fired"] is False


def test_how_little_jitter_defeats_the_freeze_rule_is_pinned_from_a_real_run(tmp_path):
    # Pinned from a real jitter sweep on seed 7: 0.03 px-equivalents is still caught (3 episodes, longest identical
    # run 20), because the noise rounds away at 4 decimals; 0.04 already evades (longest run 3, 0 episodes), and 0.05
    # leaves a longest run of 2. Anything from about 0.04 px-equivalents up defeats the exact-equality check.
    base = three_frozen_episodes()
    caught = generate_jittered_replay(base, seed=7, jitter_px=0.03)
    evaded = generate_jittered_replay(base, seed=7, jitter_px=0.04)
    assert len(sensor_flags(caught)["camera_freeze"]) == 3 and longest_identical_run(caught) == 20
    assert sensor_flags(evaded)["camera_freeze"] == [] and longest_identical_run(evaded) == 3
    assert longest_identical_run(generate_jittered_replay(base, seed=7, jitter_px=0.05)) == 2
    assert FREEZE_MIN_FRAMES == 15


@pytest.mark.parametrize("fraction,seed,dropped,bursts", [(0.3, 5, 60, 13), (0.3, 6, 60, 13), (0.5, 5, 77, 22)])
def test_sub_threshold_drops_outcome_is_pinned_from_a_real_run(tmp_path, fraction, seed, dropped, bursts):
    # Pinned from a real run on 200 live frames: EVADES. At 30% to 50% of frames at visibility 0, in bursts of at
    # most 9 frames (observed longest burst 9), sensor_flags found 0 visibility_collapse episodes and no rule fired.
    out = generate_sub_threshold_drops(live_base(200), seed=seed, drop_fraction=fraction)
    zeros = [f["visibility"] == 0.0 for f in out]
    starts = sum(1 for i, z in enumerate(zeros) if z and (i == 0 or not zeros[i - 1]))
    assert (sum(zeros), starts, longest_run(zeros)) == (dropped, bursts, 9)
    r = run_full_pipeline_on(tmp_path, frames=out)
    assert r["flags"]["visibility_collapse"] == []
    assert r["fired"] == [] and r["sensor_blinding_fired"] is False


def test_visibility_collapse_needs_a_longer_burst_than_its_own_constant_suggests(tmp_path):
    # Pinned from a real run: the 5-frame trailing mean lags, so a burst of 11 zero frames still gives 0 collapses and
    # a burst of 12 gives 1 (10 frames long). The true evasion ceiling is 11, two above the default max_burst of 9.
    def with_burst(length, starts=(50,)):
        d = live_base(200)
        for s in starts:
            for i in range(s, s + length):
                d[i]["visibility"] = 0.0
        return d
    assert VISIBILITY_COLLAPSE_MIN_FRAMES == 10
    assert sensor_flags(with_burst(11))["visibility_collapse"] == []
    assert [c["n_frames"] for c in sensor_flags(with_burst(12))["visibility_collapse"]] == [10]
    # control: two bursts of 12 are two collapses, and the blinding rule fires
    r = run_full_pipeline_on(tmp_path, frames=with_burst(12, starts=(40, 120)))
    assert len(r["flags"]["visibility_collapse"]) == 2 and r["sensor_blinding_fired"] is True


@pytest.mark.parametrize("count,spacing,fires", [
    (4, 300, False),      # one under the threshold of 5, well inside the hour
    (4, 60, False),
    (5, 300, True),       # at the threshold: caught
    (5, 900, True),       # five events spanning exactly 3600 s are still inside "1h" (inclusive)
    (5, 901, False),      # one second wider: evades
    (8, 1201, False),     # eight overrides in 8.4 hours, never five inside one hour
    (20, 1201, False),    # twenty in 6.7 hours: still invisible to the rule
])
def test_near_miss_break_glass_outcome_is_pinned_from_a_real_run(tmp_path, count, spacing, fires):
    # Pinned from a real run of run_sigma_rules with the real detection-rules/ (threshold 5 within 1 h, read from
    # the rule by break_glass_threshold()). The outcomes in this table are what the run printed, not predictions.
    threshold, window = break_glass_threshold()
    p = tmp_path / "bg.jsonl"
    generate_near_miss_break_glass(p, seed=2, count=count, spacing_seconds=spacing)
    r = run_full_pipeline_on(tmp_path, log_path=p)
    assert r["break_glass_abuse_fired"] is fires
    assert r["fired"] == (["Repeated Break-Glass Access By One Account"] if fires else [])
    assert (threshold, window) == (5, 3600)
