# Pose model

`pose_landmarker_lite.task` is Google's official MediaPipe PoseLandmarker (lite) model.
It is committed to this repository (about 5.8 MB) so a fresh clone and the CI runner can run
`pytest` offline, with no download step. It is not listed in `.gitignore`.

Expected SHA-256: `59929e1d1ee95287735ddd833b19cf4ac46d29bc7afddbbf6753c459690d574a`

`src/extract.py::verify_model_digest` checks this hash and raises `ValueError` (naming the expected and
the actual digest) on a mismatch, or `FileNotFoundError` if the file is missing. The detector builds
MediaPipe's landmarker from the same bytes it hashed, so the file cannot change between the check and the load.

To replace the model, change the file and the pinned `MODEL_SHA256` in `src/extract.py` in the same commit,
so the change shows up in code review.
