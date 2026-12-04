"""Helper that writes a tiny synthetic video for tests. No real people, no real data."""
from pathlib import Path

import cv2
import numpy as np


def make_test_video(path, n_frames=3, blank=False, size=(160, 120)):
    path = Path(path)
    w, h = size
    writer = cv2.VideoWriter(str(path), cv2.VideoWriter_fourcc(*"mp4v"), 10.0, (w, h))
    assert writer.isOpened(), "could not open video writer"
    for i in range(n_frames):
        frame = np.zeros((h, w, 3), dtype=np.uint8)
        if not blank:
            cv2.rectangle(frame, (20 + i * 5, 20), (60 + i * 5, 100), (200, 200, 200), -1)
        writer.write(frame)
    writer.release()
    return path
