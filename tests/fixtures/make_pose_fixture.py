"""Synthetic pose sequences for tests and scenarios. Fully fabricated stick-figure data:
no real person, no real video. Output matches the extract CSV schema exactly."""
import csv
import math
from pathlib import Path

HEADER = ["frame_idx", "landmark_id", "x", "y", "z", "visibility"]
TORSO_LEN = 0.3
STAND_HIP_Y = 0.55
LIE_HIP_Y = 0.85
X0 = 0.4


def _lerp(a, b, t):
    return a + (b - a) * t


def pose_frame(hip_y, theta_deg, vis=0.95, x0=X0):
    """One frame: hip centre at (x0, hip_y); shoulders TORSO_LEN away at theta from vertical."""
    th = math.radians(theta_deg)
    sh_x = x0 + TORSO_LEN * math.sin(th)
    sh_y = hip_y - TORSO_LEN * math.cos(th)
    return {"hip": (x0, hip_y), "shoulder": (sh_x, sh_y), "vis": vis}


def segment(n, start, end, fps=None):
    """n frames moving linearly from pose start=(hip_y, theta) to end=(hip_y, theta)."""
    out = []
    for i in range(n):
        t = (i + 1) / n
        out.append(pose_frame(_lerp(start[0], end[0], t), _lerp(start[1], end[1], t)))
    return out


def hold(n, pose):
    return [pose_frame(pose[0], pose[1]) for _ in range(n)]


STAND = (STAND_HIP_Y, 0.0)
LIE = (LIE_HIP_Y, 90.0)
SIT = (0.85, 0.0)  # drops as far as a fall does, torso stays upright


def fall(fps=10, stand_s=1.0, drop_s=0.4, lie_s=3.0):
    return hold(int(stand_s * fps), STAND) + segment(int(drop_s * fps), STAND, LIE) + hold(int(lie_s * fps), LIE)


def slow_lie_down(fps=10, stand_s=1.0, down_s=4.0, lie_s=3.0):
    return hold(int(stand_s * fps), STAND) + segment(int(down_s * fps), STAND, LIE) + hold(int(lie_s * fps), LIE)


def quick_sit(fps=10, stand_s=1.0, drop_s=0.4, sit_s=3.0):
    """Hips drop fast but the torso stays upright: must NOT be a fall."""
    return hold(int(stand_s * fps), STAND) + segment(int(drop_s * fps), STAND, SIT) + hold(int(sit_s * fps), SIT)


def standing(fps=10, seconds=5.0):
    return hold(int(seconds * fps), STAND)


def with_occluded(frames, indices, y_garbage=0.0):
    """Mark frames as low visibility and corrupt their coordinates."""
    out = list(frames)
    for i in indices:
        out[i] = {"hip": (0.0, y_garbage), "shoulder": (0.0, y_garbage), "vis": 0.1}
    return out


def write_pose_csv(path, frames):
    """Write frames in the extract CSV schema: 33 landmarks per frame."""
    path = Path(path)
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(HEADER)
        for idx, fr in enumerate(frames):
            hx, hy = fr["hip"]
            sx, sy = fr["shoulder"]
            for lid in range(33):
                if lid in (23, 24):
                    x, y = hx, hy
                elif lid in (11, 12):
                    x, y = sx, sy
                else:
                    x, y = (hx + sx) / 2, (hy + sy) / 2
                w.writerow([idx, lid, x, y, 0.0, fr["vis"]])
    return path
