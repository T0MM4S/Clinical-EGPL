"""Evasion fixtures: inputs built to slip past the sensor and access rules, to test what the rules really catch.

Everything here works in the pipeline's own coordinate space. The pipeline never looks at image pixels past
`extract`, so these generators do not either: pose fixtures are lists in the shape `key_frames()` returns
(`{"frame_idx", "hip": {"x", "y"}, "shoulder": {"x", "y"}, "visibility"}`, coordinates normalised to 0..1 and
rounded to 4 decimals), and they go straight into `sensor_flags()`.

"Pixels" in `jitter_px` means pixel-equivalents on a frame `frame_width_px` wide, converted to normalised units.
These generators only build inputs. What each one does to the rules is measured by tests/test_evasion.py and
written up in docs/THREAT_MODEL.md; nothing here claims an outcome.
"""
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from src.audit import log_access_event
from src.extract import VISIBILITY_COLLAPSE_MIN_FRAMES, VISIBILITY_WINDOW

ROOT = Path(__file__).resolve().parent.parent.parent.parent
BREAK_GLASS_RULE = ROOT / "detection-rules" / "break_glass_abuse.yml"


def generate_jittered_replay(base_frames: list, seed: int, jitter_px: float = 2.0,
                             frame_width_px: int = 640) -> list:
    """Add independent uniform noise of +-jitter_px/frame_width_px to hip x/y and shoulder x/y of every frame.

    `base_frames` is a frozen (identical-frame) sequence; the result is the same sequence made merely
    near-identical, which is what a replay that re-adds sensor noise would look like. frame_idx and visibility
    are copied unchanged. Coordinates are rounded to 4 decimals like key_frames(). Deterministic by `seed`.
    """
    rng = random.Random(seed)
    amp = jitter_px / frame_width_px
    out = []
    for fr in base_frames:
        def j(v):
            return round(v + rng.uniform(-amp, amp), 4)
        out.append({"frame_idx": fr["frame_idx"],
                    "hip": {"x": j(fr["hip"]["x"]), "y": j(fr["hip"]["y"])},
                    "shoulder": {"x": j(fr["shoulder"]["x"]), "y": j(fr["shoulder"]["y"])},
                    "visibility": fr["visibility"]})
    return out


def generate_sub_threshold_drops(base_frames: list, seed: int, drop_fraction: float,
                                 max_burst: int = VISIBILITY_COLLAPSE_MIN_FRAMES - 1) -> list:
    """Set visibility to 0.0 on randomly placed bursts of at most `max_burst` consecutive frames, until about
    `drop_fraction` of the frames are affected. Frames are never removed, so frame_idx stays contiguous.

    Bursts are kept at least VISIBILITY_WINDOW frames apart so two bursts cannot run together into one long
    one: a longer run would be a different test (it would be the visibility-collapse rule's own case).
    Stops early when there is no room left for another burst, so very high fractions are not reached.
    """
    if not 0.0 <= drop_fraction <= 1.0:
        raise ValueError("drop_fraction must be between 0 and 1")
    if max_burst < 1:
        raise ValueError("max_burst must be at least 1")
    rng = random.Random(seed)
    n = len(base_frames)
    out = [dict(fr) for fr in base_frames]
    dropped, target = [False] * n, round(drop_fraction * n)
    affected, attempts = 0, 0
    while affected < target and attempts < 10_000:
        attempts += 1
        length = min(rng.randint(1, max_burst), target - affected)
        start = rng.randrange(0, max(1, n - length + 1))
        lo, hi = max(0, start - VISIBILITY_WINDOW), min(n, start + length + VISIBILITY_WINDOW)
        if any(dropped[lo:hi]) or start + length > n:
            continue
        for i in range(start, start + length):
            dropped[i] = True
            out[i]["visibility"] = 0.0
        affected += length
    return out


def break_glass_threshold() -> tuple:
    """(count, timespan_seconds) at which break_glass_abuse.yml fires, read from the rule file."""
    docs = [d for d in yaml.safe_load_all(BREAK_GLASS_RULE.read_text(encoding="utf-8")) if d]
    cor = next(d for d in docs if "correlation" in d)["correlation"]
    unit = cor["timespan"][-1]
    seconds = int(cor["timespan"][:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return int(cor["condition"]["gte"]), seconds


def generate_near_miss_break_glass(log_path, seed: int, count: int, spacing_seconds: float) -> None:
    """Write a valid, signed, hash-chained log of `count` break_glass events by ONE account, `spacing_seconds`
    apart, through log_access_event (never hand-written JSON, which would add an integrity alert that has
    nothing to do with the rule under test). The caller chooses count and spacing relative to the rule's
    threshold and timespan, which break_glass_threshold() reads from the rule file. `seed` picks the rooms."""
    rng = random.Random(seed)
    start = datetime(2026, 1, 12, 2, 10, tzinfo=timezone.utc)
    Path(log_path).unlink(missing_ok=True)
    for i in range(count):
        room = f"ICU-{rng.randint(1, 9):02d}"
        log_access_event(str(log_path), f"evt-near-miss-{i + 1:03d}", "u-doc-01", "physician", "ICU", room,
                         "break_glass", f"pose:{room}", timestamp=start + timedelta(seconds=spacing_seconds * i))
