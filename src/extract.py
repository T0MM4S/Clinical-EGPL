"""Stage 1 (extract): video -> pose landmarks, with a hard privacy boundary.

Each frame is read, handed to the pose detector, and dropped on the next loop
iteration. Only the 33 landmark rows per frame are written. No image file is
ever created and no frame is appended to any list.
"""
import csv
import hashlib
import math
import os
import tempfile
from pathlib import Path

import cv2

N_LANDMARKS = 33
HEADER = ["frame_idx", "landmark_id", "x", "y", "z", "visibility"]
MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "pose_landmarker_lite.task"
MODEL_SHA256 = "59929e1d1ee95287735ddd833b19cf4ac46d29bc7afddbbf6753c459690d574a"
DEFAULT_FPS = 30.0

# Sensor-plane checks (Phase 4). They run on the per-frame torso summary, never on images.
FREEZE_MIN_FRAMES = 15          # identical hip AND shoulder coordinates for this many frames in a row
VISIBILITY_COLLAPSE_BELOW = 0.3 # the classifier also ignores frames under this visibility
VISIBILITY_COLLAPSE_MIN_FRAMES = 10
VISIBILITY_WINDOW = 5           # trailing mean over this many frames


_UNSET = object()


def _check_manifest_pin(manifest_path) -> None:
    """The signed manifest and the MODEL_SHA256 constant are two pins on one file; if they disagree, fail closed."""
    import json
    signed = json.loads(Path(manifest_path).read_text(encoding="utf-8"))["sha256"]
    if signed != MODEL_SHA256:
        raise ValueError(f"model manifest SHA-256 {signed} does not match the pinned MODEL_SHA256 {MODEL_SHA256}")


def verify_model_digest(model_path, expected_sha256: str) -> None:
    """Check the model file exists and its SHA-256 equals expected_sha256.

    Raises FileNotFoundError if the file is missing and ValueError (naming the expected and
    the actual digest) on a mismatch. Returns None.
    """
    _read_verified_bytes(model_path, expected_sha256)


def _read_verified_bytes(model_path, expected_sha256: str) -> bytes:
    model_path = Path(model_path)
    if not model_path.exists():
        raise FileNotFoundError(
            f"Pose model not found at {model_path}. Place the official "
            "pose_landmarker_lite.task file there (see models/README.md)."
        )
    data = model_path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256:
        raise ValueError(
            f"Pose model SHA-256 mismatch for {model_path}: expected {expected_sha256}, got {digest}"
        )
    return data


class PoseLandmarkerDetector:
    """Local, CPU-only MediaPipe PoseLandmarker (tasks API) in VIDEO mode.

    detect() returns 33 (x, y, z, visibility) tuples for the first pose found,
    or None when no pose is detected. It keeps no reference to the frame.
    The model file is read once, hash-verified, and PoseLandmarker is built from those same
    bytes, so the file cannot be swapped between the check and the load.
    """

    def __init__(self, model_path: str | None = None, manifest_path=_UNSET):
        default_model = model_path is None
        model_path = MODEL_PATH if default_model else model_path        # resolved at call time
        # Supply chain: the shipped model must match the signed manifest before it is read. A custom model path
        # (tests, experiments) is checked only when the caller names a manifest. Synthetic pose.csv mode and any
        # injected detector never reach this constructor, so they need no manifest.
        if default_model or manifest_path is not _UNSET:
            from src.manifest import MODEL_MANIFEST_PATH, load_trusted_key_ids, verify_model_manifest
            manifest = MODEL_MANIFEST_PATH if manifest_path is _UNSET else manifest_path
            verify_model_manifest(str(manifest), str(model_path), load_trusted_key_ids())
            _check_manifest_pin(manifest)
        model_bytes = _read_verified_bytes(model_path, MODEL_SHA256)
        import mediapipe as mp
        from mediapipe.tasks import python as mp_python
        from mediapipe.tasks.python import vision

        self._mp = mp
        options = vision.PoseLandmarkerOptions(
            base_options=mp_python.BaseOptions(
                model_asset_buffer=model_bytes,
                delegate=mp_python.BaseOptions.Delegate.CPU,
            ),
            running_mode=vision.RunningMode.VIDEO,
            num_poses=1,
        )
        self._landmarker = vision.PoseLandmarker.create_from_options(options)

    def detect(self, frame_bgr, timestamp_ms):
        rgb = cv2.cvtColor(frame_bgr, cv2.COLOR_BGR2RGB)
        image = self._mp.Image(image_format=self._mp.ImageFormat.SRGB, data=rgb)
        result = self._landmarker.detect_for_video(image, int(timestamp_ms))
        if not result.pose_landmarks:
            return None
        return [
            (lm.x, lm.y, lm.z, lm.visibility if lm.visibility is not None else 0.0)
            for lm in result.pose_landmarks[0]
        ]

    def close(self):
        self._landmarker.close()


def _usable(landmarks) -> bool:
    return (
        landmarks is not None
        and len(landmarks) == N_LANDMARKS
        and all(math.isfinite(v) for lm in landmarks for v in lm)
    )


def extract_pose_sequence(video_path: str, output_path: str, detector=None, model_path=None) -> None:
    """Write one CSV row per landmark per frame; discard every frame immediately.

    Raises FileNotFoundError if video_path does not exist, ValueError if it cannot be read as a
    video, stops before the container's reported frame count (truncated), or the model hash does
    not match. On any failure no output file is left behind, including one that existed before.
    Frames the detector returns NaN/inf or the wrong landmark count for are written as
    zero-visibility rows.
    """
    video_path = Path(video_path)
    output_path = Path(output_path)
    owns_detector = False
    cap = None
    tmp_name = None
    try:
        if not video_path.exists():
            raise FileNotFoundError(f"Video not found: {video_path}")
        if detector is None:
            owns_detector = True
            detector = PoseLandmarkerDetector(model_path)

        cap = cv2.VideoCapture(str(video_path))
        if not cap.isOpened():
            raise ValueError(f"Could not open video: {video_path}")
        fps = cap.get(cv2.CAP_PROP_FPS)
        if not fps or fps <= 0:
            fps = DEFAULT_FPS
        expected_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)

        fd, tmp_name = tempfile.mkstemp(dir=output_path.parent, prefix=".extract-", suffix=".tmp")
        n_frames = 0
        last_ts = -1
        with os.fdopen(fd, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(HEADER)
            frame_idx = 0
            while True:
                ok, frame = cap.read()
                if not ok:
                    break
                ts = max(int(frame_idx * 1000.0 / fps), last_ts + 1)  # strictly increasing
                last_ts = ts
                landmarks = detector.detect(frame, ts)
                del frame  # privacy boundary: the pixels end here
                if not _usable(landmarks):
                    # no usable pose: mark every landmark low-confidence, never crash
                    landmarks = [(0.0, 0.0, 0.0, 0.0)] * N_LANDMARKS
                for landmark_id, (x, y, z, vis) in enumerate(landmarks):
                    writer.writerow([frame_idx, landmark_id, x, y, z, vis])
                frame_idx += 1
                n_frames += 1
        if n_frames == 0:
            raise ValueError(f"No frames could be read from: {video_path}")
        if expected_frames > 0 and n_frames < expected_frames:
            raise ValueError(
                f"Video appears truncated: read {n_frames} of {expected_frames} expected frames "
                f"from {video_path}"
            )
        os.replace(tmp_name, output_path)
        tmp_name = None
    except BaseException:
        output_path.unlink(missing_ok=True)     # never leave a stale or partial output behind
        raise
    finally:
        if cap is not None:
            cap.release()
        if owns_detector and detector is not None:
            detector.close()
        if tmp_name is not None and os.path.exists(tmp_name):
            os.remove(tmp_name)


def key_frames(pose_csv) -> list:
    """One summary per frame from an extract CSV: hip and shoulder means plus mean visibility.

    This is exactly what the 01_extract checkpoint stores (coordinates rounded to 4 decimals, so two frames
    count as identical when they agree to 4 decimals). Frames missing either the hips or the shoulders are
    skipped.
    """
    import pandas as pd
    df = pd.read_csv(pose_csv)
    keys = df[df["landmark_id"].isin([11, 12, 23, 24])]
    hips = keys[keys["landmark_id"].isin([23, 24])].groupby("frame_idx")[["x", "y"]].mean()
    shoulders = keys[keys["landmark_id"].isin([11, 12])].groupby("frame_idx")[["x", "y"]].mean()
    vis = keys.groupby("frame_idx")["visibility"].mean()
    return [
        {
            "frame_idx": int(i),
            "hip": {"x": round(float(hips.loc[i, "x"]), 4), "y": round(float(hips.loc[i, "y"]), 4)},
            "shoulder": {"x": round(float(shoulders.loc[i, "x"]), 4), "y": round(float(shoulders.loc[i, "y"]), 4)},
            "visibility": round(float(vis.loc[i]), 4),
        }
        for i in sorted(hips.index.intersection(shoulders.index))
    ]


def _runs(flags, min_len):
    """[start, end] index pairs (inclusive) of every run of True that is at least min_len long."""
    out, start = [], None
    for i, f in enumerate(list(flags) + [False]):
        if f and start is None:
            start = i
        elif not f and start is not None:
            if i - start >= min_len:
                out.append((start, i - 1))
            start = None
    return out


def torso_angle_deg(frame) -> float:
    """Angle of the hip-to-shoulder segment from vertical, 0 = upright, 90 = horizontal."""
    dx = frame["shoulder"]["x"] - frame["hip"]["x"]
    dy = frame["hip"]["y"] - frame["shoulder"]["y"]
    return math.degrees(math.atan2(abs(dx), dy))


def sensor_flags(frames: list) -> dict:
    """Detect a frozen feed and a visibility collapse from a list of key_frames().

    camera_freeze: at least FREEZE_MIN_FRAMES consecutive frames whose hip AND shoulder coordinates are
        identical (so the torso-angle change is exactly zero). One episode per run. A live camera always
        jitters; a repeated frame does not. A replay that keeps the recorded jitter is NOT caught.
    visibility_collapse: the trailing VISIBILITY_WINDOW-frame mean visibility stays below
        VISIBILITY_COLLAPSE_BELOW for at least VISIBILITY_COLLAPSE_MIN_FRAMES consecutive frames.
    Episodes carry the real frame_idx of their first and last frame.
    """
    n = len(frames)
    same = [False] * n
    for i in range(1, n):
        a, b = frames[i - 1], frames[i]
        same[i] = a["hip"] == b["hip"] and a["shoulder"] == b["shoulder"]
    # a frozen run of k identical frames is k-1 "same as previous" flags plus the frame that started it
    freezes = []
    for start, end in _runs(same, FREEZE_MIN_FRAMES - 1):
        first = start - 1
        freezes.append({"start_frame": frames[first]["frame_idx"], "end_frame": frames[end]["frame_idx"],
                        "n_frames": end - first + 1})
    vis = [f["visibility"] for f in frames]
    window = [sum(vis[max(0, i - VISIBILITY_WINDOW + 1):i + 1]) / len(vis[max(0, i - VISIBILITY_WINDOW + 1):i + 1])
              for i in range(n)]
    collapses = []
    for start, end in _runs([w < VISIBILITY_COLLAPSE_BELOW for w in window], VISIBILITY_COLLAPSE_MIN_FRAMES):
        collapses.append({"start_frame": frames[start]["frame_idx"], "end_frame": frames[end]["frame_idx"],
                          "n_frames": end - start + 1,
                          "min_window_visibility": round(min(window[start:end + 1]), 4)})
    angles = [torso_angle_deg(f) for f in frames]
    return {
        "freeze_min_frames": FREEZE_MIN_FRAMES,
        "visibility_below": VISIBILITY_COLLAPSE_BELOW,
        "visibility_min_frames": VISIBILITY_COLLAPSE_MIN_FRAMES,
        "visibility_window_frames": VISIBILITY_WINDOW,
        "max_torso_angle_delta_deg": round(max((abs(b - a) for a, b in zip(angles, angles[1:])), default=0.0), 3),
        "min_window_visibility": round(min(window), 4) if window else None,
        "camera_freeze": freezes,
        "visibility_collapse": collapses,
    }
