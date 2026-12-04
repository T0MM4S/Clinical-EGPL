# Pose model

`pose_landmarker_lite.task` is Google's official MediaPipe PoseLandmarker (lite) model.
It is not committed (see `.gitignore`). Place it in this folder.

Expected SHA-256: `59929e1d1ee95287735ddd833b19cf4ac46d29bc7afddbbf6753c459690d574a`

`src/extract.py` verifies this hash before loading the model and raises `ValueError` on mismatch.
