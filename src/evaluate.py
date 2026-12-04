"""Stage 3 (evaluate): score clip-level predictions against ground truth, log to MLflow.

Metrics are clip-level. false_alarms_per_hour is false alarms per hour of the
footage supplied, which on staged clips is NOT a clinical per-patient-day rate.
Undefined rates (no positives, no negatives, no footage) are None, never NaN.
MLflow uses the local file store only; there is no tracking server.
"""
import math
import os
from pathlib import Path

import numpy as np

# MLflow 3.x puts the file store in maintenance mode and refuses it unless opted in.
# The design requires the local ./mlruns file store (no server), so opt in explicitly.
os.environ.setdefault("MLFLOW_ALLOW_FILE_STORE", "true")

from mlflow.tracking import MlflowClient  # noqa: E402  (must follow the env opt-in)

EXPERIMENT_NAME = "patient-safety-ai-lab"
DEFAULT_STORE = "./mlruns"


def _as_bool_map(values, label):
    """Clip id -> bool. Only real bools count: strings, NaN and ints would silently corrupt the metrics."""
    if not isinstance(values, dict):
        raise TypeError(f"{label} must be a dict of clip id -> bool, got {type(values).__name__}")
    out = {}
    for clip_id, v in values.items():
        if not isinstance(v, (bool, np.bool_)):
            raise TypeError(f"{label}[{clip_id!r}] must be a bool, got {v!r} ({type(v).__name__})")
        out[clip_id] = bool(v)
    return out


def _ratio(num, den):
    return None if den == 0 else num / den


def evaluate_run(predictions: dict, ground_truth: dict, footage_seconds, run_name, params,
                 tracking_uri=None) -> dict:
    """Compute sensitivity, specificity and false_alarms_per_hour and log the run.

    predictions / ground_truth: dict of clip id -> bool (True = fall), covering the same clips.
    footage_seconds: total duration of the footage scored (<= 0 -> rate is None).
    """
    predictions = _as_bool_map(predictions, "predictions")
    ground_truth = _as_bool_map(ground_truth, "ground_truth")
    if predictions.keys() != ground_truth.keys():
        diff = sorted(map(str, predictions.keys() ^ ground_truth.keys()))
        raise ValueError(f"predictions and ground_truth must cover the same clips; mismatched: {diff}")

    pairs = [(predictions[k], ground_truth[k]) for k in sorted(predictions, key=str)]
    tp = sum(p and g for p, g in pairs)
    fp = sum(p and not g for p, g in pairs)
    tn = sum(not p and not g for p, g in pairs)
    fn = sum(not p and g for p, g in pairs)

    usable = footage_seconds is not None and math.isfinite(footage_seconds) and footage_seconds > 0
    hours = footage_seconds / 3600.0 if usable else 0.0
    result = {
        "sensitivity": _ratio(tp, tp + fn),
        "specificity": _ratio(tn, tn + fp),
        "false_alarms_per_hour": _ratio(fp, hours),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "n_clips": len(pairs),
        "footage_seconds": footage_seconds,
    }

    if tracking_uri is None:
        tracking_uri = Path(DEFAULT_STORE).resolve().as_uri()
    client = MlflowClient(tracking_uri=tracking_uri)
    experiment = client.get_experiment_by_name(EXPERIMENT_NAME)
    experiment_id = experiment.experiment_id if experiment else client.create_experiment(EXPERIMENT_NAME)
    run = client.create_run(experiment_id, run_name=run_name)
    try:
        for key, value in (params or {}).items():
            client.log_param(run.info.run_id, key, value)
        for key in ("sensitivity", "specificity", "false_alarms_per_hour", "tp", "fp", "tn", "fn", "n_clips"):
            if result[key] is not None:
                client.log_metric(run.info.run_id, key, float(result[key]))
        client.set_terminated(run.info.run_id, "FINISHED")
    except Exception:
        client.set_terminated(run.info.run_id, "FAILED")
        raise
    result["mlflow_run_id"] = run.info.run_id
    return result
