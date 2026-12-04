import numpy as np
import pytest
from mlflow.tracking import MlflowClient

from src.evaluate import evaluate_run


def uri(tmp_path):
    return (tmp_path / "mlruns").as_uri()


def clips(*values):
    """{'clip0': v0, 'clip1': v1, ...}: predictions and ground truth are keyed by clip id."""
    return {f"clip{i}": v for i, v in enumerate(values)}


def test_perfect_run(tmp_path):
    r = evaluate_run(clips(True, False, True, False), clips(True, False, True, False), 3600.0,
                     "perfect", {"k": 1}, tracking_uri=uri(tmp_path))
    assert r["sensitivity"] == 1.0 and r["specificity"] == 1.0
    assert r["false_alarms_per_hour"] == 0.0


def test_mixed_run_known_answer(tmp_path):
    preds = clips(True, True, False, False, True, False)
    truth = clips(True, False, False, True, True, False)
    r = evaluate_run(preds, truth, 1800.0, "mixed", {}, tracking_uri=uri(tmp_path))
    assert (r["tp"], r["fp"], r["tn"], r["fn"]) == (2, 1, 2, 1)
    assert r["sensitivity"] == pytest.approx(2 / 3)
    assert r["specificity"] == pytest.approx(2 / 3)
    assert r["false_alarms_per_hour"] == pytest.approx(2.0)   # 1 false alarm in half an hour
    assert r["n_clips"] == 6


def test_clips_are_matched_by_key_not_by_order(tmp_path):
    preds = {"b": False, "a": True}
    truth = {"a": True, "b": False}
    r = evaluate_run(preds, truth, 60.0, "order", {}, tracking_uri=uri(tmp_path))
    assert (r["tp"], r["tn"], r["fp"], r["fn"]) == (1, 1, 0, 0)


@pytest.mark.parametrize("footage", [0, 0.0, -10.0, float("inf"), float("nan"), None])
def test_unusable_footage_gives_none_not_error_or_a_perfect_rate(tmp_path, footage):
    r = evaluate_run(clips(True, False), clips(False, False), footage, "z", {}, tracking_uri=uri(tmp_path))
    assert r["false_alarms_per_hour"] is None


def test_undefined_rates_are_none_not_nan_or_error(tmp_path):
    only_neg = evaluate_run(clips(False, True), clips(False, False), 60.0, "n", {}, tracking_uri=uri(tmp_path))
    assert only_neg["sensitivity"] is None and only_neg["specificity"] == 0.5
    only_pos = evaluate_run(clips(True, False), clips(True, True), 60.0, "p", {}, tracking_uri=uri(tmp_path))
    assert only_pos["specificity"] is None and only_pos["sensitivity"] == 0.5
    empty = evaluate_run({}, {}, 60.0, "e", {}, tracking_uri=uri(tmp_path))
    assert empty["sensitivity"] is None and empty["specificity"] is None and empty["n_clips"] == 0


def test_mismatched_clip_ids_raise(tmp_path):
    with pytest.raises(ValueError, match="same clips"):
        evaluate_run({"a": True}, {"a": True, "b": False}, 60.0, "bad", {}, tracking_uri=uri(tmp_path))
    with pytest.raises(ValueError, match="same clips"):
        evaluate_run({"a": True}, {"b": True}, 60.0, "bad", {}, tracking_uri=uri(tmp_path))


def test_a_list_instead_of_a_dict_is_rejected(tmp_path):
    with pytest.raises(TypeError):
        evaluate_run([True, False], [True, False], 60.0, "list", {}, tracking_uri=uri(tmp_path))


@pytest.mark.parametrize("bad", ["False", "0", float("nan"), 1, 0, None])
def test_non_bool_values_raise_type_error(tmp_path, bad):
    with pytest.raises(TypeError):
        evaluate_run({"a": bad}, {"a": False}, 60.0, "strings", {}, tracking_uri=uri(tmp_path))
    with pytest.raises(TypeError):
        evaluate_run({"a": False}, {"a": bad}, 60.0, "strings", {}, tracking_uri=uri(tmp_path))


def test_numpy_bools_are_accepted(tmp_path):
    r = evaluate_run({"a": np.bool_(True), "b": np.bool_(False)}, {"a": np.bool_(True), "b": np.bool_(False)},
                     60.0, "np", {}, tracking_uri=uri(tmp_path))
    assert r["sensitivity"] == 1.0


def test_logs_params_and_metrics_to_mlflow(tmp_path):
    r = evaluate_run(clips(True, False, True), clips(True, False, False), 7200.0, "logged",
                     {"drop_velocity": 0.5, "dataset": "synthetic"}, tracking_uri=uri(tmp_path))
    client = MlflowClient(tracking_uri=uri(tmp_path))
    run = client.get_run(r["mlflow_run_id"])
    assert run.info.run_name == "logged"
    assert run.data.params == {"drop_velocity": "0.5", "dataset": "synthetic"}
    assert run.data.metrics["sensitivity"] == 1.0
    assert run.data.metrics["specificity"] == pytest.approx(0.5)
    assert run.data.metrics["false_alarms_per_hour"] == pytest.approx(0.5)


def test_none_metrics_are_not_logged(tmp_path):
    r = evaluate_run(clips(True), clips(True), 0, "nometrics", {}, tracking_uri=uri(tmp_path))
    run = MlflowClient(tracking_uri=uri(tmp_path)).get_run(r["mlflow_run_id"])
    assert "false_alarms_per_hour" not in run.data.metrics
    assert "specificity" not in run.data.metrics


def test_default_store_is_local_mlruns_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    evaluate_run(clips(True), clips(True), 60.0, "default", {})
    assert (tmp_path / "mlruns").is_dir()
