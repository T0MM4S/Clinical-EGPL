"""Stage 2 (classify): pose landmarks -> per-frame fall decision.

A deliberately transparent rule, not a trained model. A fall needs BOTH:
  1. a rapid downward hip movement (vertical hip-drop velocity), and
  2. a torso that then stays near-horizontal on the ground for a minimum time.
A quick sit (hips drop, torso upright) and a slow lie-down (torso ends up
horizontal, hips never move fast) are therefore not falls.

Coordinates are MediaPipe-normalised (y grows downward, 0..1 of image height),
so velocities are in image-heights per second.
"""
import math
import os

import pandas as pd

LEFT_SHOULDER, RIGHT_SHOULDER = 11, 12
LEFT_HIP, RIGHT_HIP = 23, 24

MIN_VISIBILITY = 0.3          # landmarks below this are ignored entirely
DROP_VELOCITY = 0.5           # image-heights/second; hip-drop speed that counts as "rapid"
VELOCITY_SPAN_S = 0.25        # look-back used to measure hip velocity
HORIZONTAL_ANGLE_DEG = 60.0   # torso angle from vertical beyond which the body counts as lying
GROUND_TIME_S = 1.0           # how long the torso must stay horizontal after the drop
DROP_BEFORE_S = 2.0           # the drop must happen up to this long before lying down...
DROP_AFTER_S = 1.0            # ...or up to this long after lying down begins

_TAN_HORIZONTAL = math.tan(math.radians(HORIZONTAL_ANGLE_DEG))


def _pair_mean(rows, ids):
    """Mean (x, y) of the listed landmarks that are visible and finite; None if none are."""
    pts = [
        (r[0], r[1])
        for lid, r in rows.items()
        if lid in ids and r[2] >= MIN_VISIBILITY and all(math.isfinite(v) for v in r)
    ]
    if not pts:
        return None
    return sum(p[0] for p in pts) / len(pts), sum(p[1] for p in pts) / len(pts)


def _frame_geometry(rows):
    """(hip_y, torso_is_horizontal) for a frame, or None when evidence is insufficient."""
    hip = _pair_mean(rows, (LEFT_HIP, RIGHT_HIP))
    shoulder = _pair_mean(rows, (LEFT_SHOULDER, RIGHT_SHOULDER))
    if hip is None or shoulder is None:
        return None
    dx, dy = abs(shoulder[0] - hip[0]), abs(shoulder[1] - hip[1])
    return hip[1], dx > _TAN_HORIZONTAL * dy


def classify_fall(landmarks_csv_path: str, fps: float) -> list[dict]:
    """Return one dict per frame: frame_idx, timestamp_s, score (0..1), is_fall.

    Frames without enough visible hip/shoulder landmarks are "insufficient
    evidence": score 0.0, is_fall False, and they never enter velocity math.
    An empty file (zero bytes or header only) returns [].
    """
    if not (isinstance(fps, (int, float)) and math.isfinite(fps) and fps > 0):
        raise ValueError(f"fps must be a finite positive number, got {fps!r}")
    # At low frame rates consecutive frames can be further apart than the look-back,
    # which would leave no reference frame and hide every fall. Always allow one-and-a-half frames.
    span = max(VELOCITY_SPAN_S, 1.5 / fps)
    if os.path.getsize(landmarks_csv_path) == 0:
        return []
    df = pd.read_csv(landmarks_csv_path)
    if df.empty:
        return []

    wanted = {LEFT_SHOULDER, RIGHT_SHOULDER, LEFT_HIP, RIGHT_HIP}
    sub = df[df["landmark_id"].isin(wanted)]
    by_frame = {}
    for frame_idx, lid, x, y, vis in zip(
        sub["frame_idx"], sub["landmark_id"], sub["x"], sub["y"], sub["visibility"]
    ):
        by_frame.setdefault(int(frame_idx), {})[int(lid)] = (float(x), float(y), float(vis))

    results = []
    valid = []                 # (t, hip_y) of frames usable for velocity math
    drops = []                 # (t, velocity) samples at or above DROP_VELOCITY
    horizontal_since = None    # start time of the current uninterrupted horizontal run

    for frame_idx in sorted(int(i) for i in df["frame_idx"].unique()):
        t = frame_idx / fps
        geo = _frame_geometry(by_frame.get(frame_idx, {}))
        score, is_fall = 0.0, False

        if geo is not None:
            hip_y, horizontal = geo

            # hip-drop velocity over the farthest valid frame within VELOCITY_SPAN_S
            ref = next(((tj, yj) for tj, yj in valid if 0 < t - tj <= span), None)
            if ref is not None:
                velocity = (hip_y - ref[1]) / (t - ref[0])   # positive = moving down
                if velocity >= DROP_VELOCITY:
                    drops.append((t, velocity))
            valid.append((t, hip_y))
            valid = [(tj, yj) for tj, yj in valid if t - tj <= span]

            if horizontal:
                if horizontal_since is None:
                    horizontal_since = t
                peak = max(
                    (v for td, v in drops
                     if horizontal_since - DROP_BEFORE_S <= td <= horizontal_since + DROP_AFTER_S),
                    default=0.0,
                )
                drop_part = min(1.0, peak / DROP_VELOCITY)
                ground_part = min(1.0, (t - horizontal_since) / GROUND_TIME_S)
                score = drop_part * ground_part
                is_fall = score >= 1.0
            else:
                horizontal_since = None

        results.append(
            {"frame_idx": frame_idx, "timestamp_s": t, "score": float(score), "is_fall": bool(is_fall)}
        )
    return results
