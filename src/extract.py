"""Stage 1 (extract): video -> pose landmarks, with a hard privacy boundary.

Each frame is read, handed to the pose detector, and dropped on the next loop
iteration. Only the 33 landmark rows per frame are written. No image file is
ever created and no frame is appended to any list.
"""
import csv
import hashlib
import os
import tempfile
from pathlib import Path

import cv2

N_LANDMARKS = 33
HEADER = ["frame_idx", "landmark_id", "x", "y", "z", "visibility"]
MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "pose_landmarker_lite.task"
MODEL_SHA256 = "59929e1d1ee95287735ddd833b19cf4ac46d29bc7afddbbf6753c459690d574a"
DEFAULT_FPS = 30.0


def verify_model(model_path) -> Path:
    """Check the model file exists and matches the pinned SHA-256."""
    model_path = Path(model_path)
    if not model_path.exists():
        raise FileNotFoundError(
            f"Pose model not found at {model_path}. Place the official "
            "pose_landmarker_lite.task file there (see models/README.md)."
        )
    digest = hashlib.sha256(model_path.read_bytes()).hexdigest()
    if digest != MODEL_SHA256:
        raise ValueError(
            f"Pose model SHA-256 mismatch for {model_path}: expected {MODEL_SHA256}, got {digest}"
        )
    return model_path


class PoseLandmarkerDetector:
    """Local, CPU-only MediaPipe PoseLandmarker (tasks API) in VIDEO mode.

    detect() returns 33 (x, y, z, visibility) tuples for the first pose found,
    or None when no pose is detected. It keeps no reference to the frame.
    The model file is hash-verified before PoseLandmarker is initialized.
    """

    def __init__(self, model_path=MODEL_PATH):
        model_path = verify_model(model_path)
        import mediapipe as mp
        from mediapipe.tasks import python as mp_python
        from mediapipe.tasks.python import vision

        self._mp = mp
        options = vision.PoseLandmarkerOptions(
            base_options=mp_python.BaseOptions(
                model_asset_path=str(model_path),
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


def extract_pose_sequence(video_path: str, output_path: str, detector=None, model_path=None) -> None:
    """Write one CSV row per landmark per frame; discard every frame immediately.

    Raises FileNotFoundError if video_path does not exist, ValueError if it
    cannot be read as a video or the model hash does not match. On any failure
    no output file is left behind.
    """
    video_path = Path(video_path)
    output_path = Path(output_path)
    if not video_path.exists():
        raise FileNotFoundError(f"Video not found: {video_path}")

    owns_detector = detector is None
    if owns_detector:
        detector = PoseLandmarkerDetector(model_path or MODEL_PATH)

    cap = cv2.VideoCapture(str(video_path))
    tmp_name = None
    try:
        if not cap.isOpened():
            raise ValueError(f"Could not open video: {video_path}")
        fps = cap.get(cv2.CAP_PROP_FPS)
        if not fps or fps <= 0:
            fps = DEFAULT_FPS

        fd, tmp_name = tempfile.mkstemp(
            dir=output_path.parent, prefix=".extract-", suffix=".tmp"
        )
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
                if landmarks is None or len(landmarks) != N_LANDMARKS:
                    # no usable pose: mark every landmark low-confidence, never crash
                    landmarks = [(0.0, 0.0, 0.0, 0.0)] * N_LANDMARKS
                for landmark_id, (x, y, z, vis) in enumerate(landmarks):
                    writer.writerow([frame_idx, landmark_id, x, y, z, vis])
                frame_idx += 1
                n_frames += 1
        if n_frames == 0:
            raise ValueError(f"No frames could be read from: {video_path}")
        os.replace(tmp_name, output_path)
        tmp_name = None
    finally:
        cap.release()
        if owns_detector:
            detector.close()
        if tmp_name is not None and os.path.exists(tmp_name):
            os.remove(tmp_name)
