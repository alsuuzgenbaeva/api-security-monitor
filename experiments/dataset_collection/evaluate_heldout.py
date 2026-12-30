"""Independent Phase 11.9 evaluation of frozen models on the held-out test set.

The preflight phase verifies the prepared-dataset manifest, source hashes,
dependency versions, serialized model hashes, feature contract, and persisted
validation thresholds before test rows are loaded.  This module never calls
``fit`` and never changes model configurations or thresholds.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import platform
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

import joblib
import numpy as np
import sklearn
from sklearn.metrics import average_precision_score, roc_auc_score

from experiments.dataset_collection.prepare_dataset import (
    FEATURE_COLUMNS,
    PreparationError,
    sha256_file,
)
from experiments.dataset_collection.train_models import (
    CLASS_TO_INT,
    INT_TO_CLASS,
    REQUIRED_PROVENANCE_COLUMNS,
    _read_csv,
    _read_json,
    _write_csv,
    _write_json,
    verify_prepared_dataset,
)


EVALUATION_SCHEMA_VERSION = "held-out-evaluation/1.0.0"
MODEL_NAMES = ("random_forest", "isolation_forest")
METRIC_NAMES = (
    "accuracy",
    "precision",
    "recall",
    "f1",
    "specificity",
    "false_positive_rate",
    "roc_auc",
    "average_precision",
)


def _runtime_dependencies() -> dict[str, str]:
    return {
        "python": platform.python_version(),
        "numpy": np.__version__,
        "scikit_learn": sklearn.__version__,
        "joblib": joblib.__version__,
    }


def _read_exact_dependencies(path: Path) -> dict[str, str]:
    expected = _read_json(path)
    actual = _runtime_dependencies()
    for name, version in expected.items():
        if actual.get(name) != version:
            raise PreparationError(f"dependency mismatch for {name}: expected {version}, got {actual.get(name)}")
    return {name: actual[name] for name in sorted(actual)}


def _verify_config_matches_validation(modeling_root: Path, model_name: str) -> dict[str, Any]:
    config = _read_json(modeling_root / model_name / "config.json")
    validation = _read_json(modeling_root / "validation_metrics.json")
    selected = validation.get(model_name, {})
    if config.get("model") != model_name:
        raise PreparationError(f"frozen config names the wrong model: {model_name}")
    if tuple(config.get("feature_columns", ())) != FEATURE_COLUMNS:
        raise PreparationError(f"frozen config feature order mismatch: {model_name}")
    if config.get("parameters") != selected.get("parameters"):
        raise PreparationError(f"frozen parameters do not match validation selection: {model_name}")
    if config.get("threshold") != selected.get("threshold"):
        raise PreparationError(f"frozen threshold does not exactly match validation selection: {model_name}")
    if config.get("validation_row_count") != 120:
        raise PreparationError(f"unexpected validation count in frozen config: {model_name}")
    return config


def _verify_pipeline(modeling_root: Path, model_name: str, config: Mapping[str, Any]) -> Any:
    path = modeling_root / model_name / "model.joblib"
    if not path.is_file():
        raise PreparationError(f"missing frozen model: {path}")
    pipeline = joblib.load(path)
    expected_step = "random_forest" if model_name == "random_forest" else "isolation_forest"
    if not hasattr(pipeline, "named_steps") or expected_step not in pipeline.named_steps:
        raise PreparationError(f"unexpected serialized pipeline for {model_name}")
    estimator = pipeline.named_steps[expected_step]
    if getattr(pipeline, "n_features_in_", None) != len(FEATURE_COLUMNS):
        raise PreparationError(f"serialized pipeline feature count mismatch: {model_name}")
    for parameter, expected in config["parameters"].items():
        actual = estimator.get_params().get(parameter)
        if actual != expected:
            raise PreparationError(f"serialized {model_name} parameter mismatch: {parameter}")
    if model_name == "random_forest":
        if list(getattr(estimator, "classes_", ())) != [0, 1]:
            raise PreparationError("serialized Random Forest does not contain both binary classes")
    else:
        if estimator.get_params().get("contamination") != "auto":
            raise PreparationError("serialized Isolation Forest contamination differs from frozen configuration")
    return pipeline


def preflight(prepared_root: Path, modeling_root: Path) -> dict[str, Any]:
    """Verify all frozen inputs before loading test observations."""

    prepared_root = prepared_root.resolve()
    modeling_root = modeling_root.resolve()
    prepared_verification = verify_prepared_dataset(prepared_root)
    model_manifest = _read_json(modeling_root / "manifest.json")
    if model_manifest.get("source_hashes_verified") is not True:
        raise PreparationError("modeling manifest does not verify source hashes")
    if tuple(model_manifest.get("feature_columns", ())) != FEATURE_COLUMNS:
        raise PreparationError("modeling manifest feature order mismatch")
    if model_manifest.get("prepared_split_counts") != {"train": 360, "validation": 120, "test": 120, "total": 600}:
        raise PreparationError("modeling manifest prepared split counts are not frozen expected counts")
    protection = model_manifest.get("test_partition", {})
    if any(protection.get(key) is not False for key in ("used_for_training", "used_for_selection", "used_for_evaluation")):
        raise PreparationError("modeling manifest does not document held-out test protection")
    source_manifest_hash = sha256_file(prepared_root / "manifest.json")
    split_manifest_hash = sha256_file(prepared_root / "split_manifest.json")
    if model_manifest.get("source_manifest_sha256") != source_manifest_hash:
        raise PreparationError("prepared manifest hash does not match frozen modeling manifest")
    if model_manifest.get("split_manifest_sha256") != split_manifest_hash:
        raise PreparationError("prepared split manifest hash does not match frozen modeling manifest")
    dependencies = _read_exact_dependencies(modeling_root / "dependencies.json")
    configs = {name: _verify_config_matches_validation(modeling_root, name) for name in MODEL_NAMES}
    pipelines = {name: _verify_pipeline(modeling_root, name, configs[name]) for name in MODEL_NAMES}
    artifact_hashes = {}
    for name in MODEL_NAMES:
        for filename in ("model.joblib", "config.json"):
            path = modeling_root / name / filename
            artifact_hashes[f"{name}/{filename}"] = sha256_file(path)
    for filename in ("manifest.json", "dependencies.json", "feature_schema.json", "validation_metrics.json"):
        artifact_hashes[filename] = sha256_file(modeling_root / filename)
    return {
        "prepared_root": prepared_root,
        "modeling_root": modeling_root,
        "prepared_verification": prepared_verification,
        "model_manifest": model_manifest,
        "dependencies": dependencies,
        "configs": configs,
        "pipelines": pipelines,
        "artifact_hashes": artifact_hashes,
        "test_rows_loaded": False,
    }


def _load_test_split(prepared_root: Path) -> tuple[np.ndarray, np.ndarray, list[dict[str, str]]]:
    """Load test rows only after preflight has completed."""

    directory = prepared_root / "test"
    feature_rows = _read_csv(directory / "features.csv", FEATURE_COLUMNS)
    label_rows = _read_csv(directory / "labels.csv", ("dataset_row_index", "ground_truth_label"))
    provenance_rows = _read_csv(directory / "provenance.csv")
    if len(feature_rows) != 120 or len(label_rows) != 120 or len(provenance_rows) != 120:
        raise PreparationError("held-out test partition does not contain exactly 120 aligned rows")
    if not REQUIRED_PROVENANCE_COLUMNS.issubset(provenance_rows[0].keys()):
        raise PreparationError("held-out provenance is missing required reporting fields")
    values: list[list[float]] = []
    labels: list[int] = []
    indices: list[int] = []
    for position, (feature, label, provenance) in enumerate(zip(feature_rows, label_rows, provenance_rows), start=1):
        if label.get("dataset_row_index") != provenance.get("dataset_row_index"):
            raise PreparationError(f"held-out row correspondence failed at position {position}")
        try:
            indices.append(int(label["dataset_row_index"]))
            target = CLASS_TO_INT[label["ground_truth_label"]]
        except (KeyError, TypeError, ValueError) as exc:
            raise PreparationError(f"invalid held-out row at position {position}") from exc
        row_values: list[float] = []
        for column in FEATURE_COLUMNS:
            try:
                value = float(feature[column])
            except (KeyError, TypeError, ValueError) as exc:
                raise PreparationError(f"invalid held-out feature at position {position}") from exc
            if not math.isfinite(value):
                raise PreparationError(f"non-finite held-out feature at position {position}")
            row_values.append(value)
        values.append(row_values)
        labels.append(target)
        if provenance.get("split_name") != "test":
            raise PreparationError(f"held-out provenance split mismatch at position {position}")
    if indices != list(range(481, 601)):
        raise PreparationError("held-out row indices are not the frozen 481-600 test range")
    target_array = np.asarray(labels, dtype=np.int8)
    if np.bincount(target_array, minlength=2).tolist() != [60, 60]:
        raise PreparationError("held-out test class balance is not 60/60")
    matrix = np.asarray(values, dtype=np.float64)
    if matrix.shape != (120, len(FEATURE_COLUMNS)) or not np.isfinite(matrix).all():
        raise PreparationError("held-out feature matrix shape or finiteness mismatch")
    return matrix, target_array, provenance_rows


def apply_frozen_threshold(scores: Sequence[float], threshold: float) -> np.ndarray:
    scores_array = np.asarray(scores, dtype=np.float64)
    if not np.isfinite(scores_array).all() or not math.isfinite(float(threshold)):
        raise PreparationError("cannot apply a non-finite frozen score or threshold")
    return (scores_array >= float(threshold)).astype(np.int8)


def calculate_metrics(y_true: Sequence[int], scores: Sequence[float], threshold: float) -> dict[str, Any]:
    y = np.asarray(y_true, dtype=np.int8)
    score_array = np.asarray(scores, dtype=np.float64)
    predicted = apply_frozen_threshold(score_array, threshold)
    if len(y) != len(predicted) or not len(y) or not set(np.unique(y)).issubset({0, 1}):
        raise PreparationError("metric calculation requires aligned binary labels")
    tn = int(np.sum((y == 0) & (predicted == 0)))
    fp = int(np.sum((y == 0) & (predicted == 1)))
    fn = int(np.sum((y == 1) & (predicted == 0)))
    tp = int(np.sum((y == 1) & (predicted == 1)))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    specificity = tn / (tn + fp) if tn + fp else None
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "support": int(len(y)),
        "normal_support": int(np.sum(y == 0)),
        "anomalous_support": int(np.sum(y == 1)),
        "accuracy": float(np.mean(predicted == y)),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "specificity": float(specificity) if specificity is not None else None,
        "false_positive_rate": float(1.0 - specificity) if specificity is not None else None,
        "roc_auc": float(roc_auc_score(y, score_array)) if len(np.unique(y)) == 2 else None,
        "average_precision": float(average_precision_score(y, score_array)) if int(np.sum(y)) > 0 else None,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "threshold": float(threshold),
        "predicted_anomalous_count": int(np.sum(predicted)),
    }


def _per_scenario(y: np.ndarray, scores: np.ndarray, threshold: float, provenance: Sequence[Mapping[str, str]]) -> dict[str, Any]:
    scenarios: dict[str, list[int]] = {}
    for index, row in enumerate(provenance):
        scenarios.setdefault(row["scenario_id"], []).append(index)
    result = {}
    for scenario, indices in sorted(scenarios.items()):
        metric = calculate_metrics(y[indices], scores[indices], threshold)
        metric["group_count"] = len({provenance[index]["logical_plan_group_id"] for index in indices})
        result[scenario] = metric
    return result


def _curve_points(y: np.ndarray, scores: np.ndarray, curve: str) -> list[tuple[float, float]]:
    order = np.argsort(-scores, kind="mergesort")
    sorted_y = y[order]
    positives = int(np.sum(y == 1))
    negatives = int(np.sum(y == 0))
    points: list[tuple[float, float]] = [(0.0, 0.0)]
    tp = fp = 0
    for value in sorted_y:
        if value == 1:
            tp += 1
        else:
            fp += 1
        if curve == "roc":
            points.append((fp / negatives, tp / positives))
        else:
            recall = tp / positives
            precision = tp / (tp + fp) if tp + fp else 1.0
            points.append((recall, precision))
    if curve == "pr":
        points.append((1.0, 0.0))
    return points


def _scale_point(x: float, y: float, left: int, top: int, width: int, height: int) -> tuple[float, float]:
    return left + x * width, top + height - y * height


def _write_curve_svg(path: Path, curves: Mapping[str, Sequence[tuple[float, float]]], title: str, x_label: str, y_label: str, baseline: float | None = None) -> None:
    left, top, width, height = 88, 52, 600, 270
    colors = ("#1f77b4", "#d62728")
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="780" height="410" viewBox="0 0 780 410">', '<rect width="100%" height="100%" fill="white"/>', f'<text x="88" y="28" font-family="sans-serif" font-size="18" font-weight="bold">{title}</text>']
    for tick in range(6):
        value = tick / 5
        x = left + value * width
        y = top + height - value * height
        parts.append(f'<line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{top + height}" stroke="#eeeeee"/>')
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left + width}" y2="{y:.1f}" stroke="#eeeeee"/>')
        parts.append(f'<text x="{x - 8:.1f}" y="{top + height + 20}" font-family="sans-serif" font-size="11">{value:.1f}</text>')
        parts.append(f'<text x="{left - 28}" y="{y + 4:.1f}" font-family="sans-serif" font-size="11">{value:.1f}</text>')
    if baseline is not None:
        y = top + height - baseline * height
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left + width}" y2="{y:.1f}" stroke="#777777" stroke-dasharray="5,5"/>')
    for index, (name, points) in enumerate(curves.items()):
        path_data = " ".join(("M" if point_index == 0 else "L") + f" {(_scale_point(x, y, left, top, width, height)[0]):.1f},{(_scale_point(x, y, left, top, width, height)[1]):.1f}" for point_index, (x, y) in enumerate(points))
        parts.append(f'<path d="{path_data}" fill="none" stroke="{colors[index]}" stroke-width="3"/>')
        legend_x = left + 24 + index * 205
        parts.append(f'<line x1="{legend_x}" y1="{top + height + 60}" x2="{legend_x + 24}" y2="{top + height + 60}" stroke="{colors[index]}" stroke-width="3"/>')
        parts.append(f'<text x="{legend_x + 32}" y="{top + height + 64}" font-family="sans-serif" font-size="12">{name}</text>')
    parts.append(f'<text x="{left + width / 2 - 40}" y="{top + height + 42}" font-family="sans-serif" font-size="12">{x_label}</text>')
    parts.append(f'<text transform="translate(20 {top + height / 2}) rotate(-90)" font-family="sans-serif" font-size="12">{y_label}</text>')
    parts.append("</svg>")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(parts) + "\n", encoding="utf-8", newline="\n")


def _write_metric_svg(path: Path, metrics: Mapping[str, Mapping[str, Any]]) -> None:
    names = list(metrics)
    metric_names = ("accuracy", "f1", "specificity", "roc_auc", "average_precision")
    colors = ("#4c78a8", "#f58518", "#54a24b", "#e45756", "#72b7b2")
    left, top, width, height = 88, 50, 650, 260
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" width="820" height="410" viewBox="0 0 820 410">', '<rect width="100%" height="100%" fill="white"/>', '<text x="88" y="28" font-family="sans-serif" font-size="18" font-weight="bold">Held-out test metric comparison</text>']
    for tick in range(6):
        value = tick / 5
        y = top + height - value * height
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left + width}" y2="{y:.1f}" stroke="#eeeeee"/>')
        parts.append(f'<text x="{left - 28}" y="{y + 4:.1f}" font-family="sans-serif" font-size="11">{value:.1f}</text>')
    cluster_width = 190
    bar_width = 25
    for model_index, name in enumerate(names):
        cluster_x = left + 80 + model_index * 310
        for metric_index, metric_name in enumerate(metric_names):
            value = max(0.0, min(1.0, float(metrics[name][metric_name])))
            bar_height = value * height
            x = cluster_x + metric_index * (bar_width + 7)
            y = top + height - bar_height
            parts.append(f'<rect x="{x}" y="{y:.1f}" width="{bar_width}" height="{bar_height:.1f}" fill="{colors[metric_index]}"/>')
            parts.append(f'<text x="{x - 4}" y="{top + height + 18}" font-family="sans-serif" font-size="9">{metric_name.replace("average_precision", "AP").replace("roc_auc", "AUC").upper()}</text>')
        parts.append(f'<text x="{cluster_x + 55}" y="{top + height + 46}" font-family="sans-serif" font-size="12">{name}</text>')
    parts.extend(["</svg>"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(parts) + "\n", encoding="utf-8", newline="\n")


def _write_confusion_svg(path: Path, metrics: Mapping[str, Mapping[str, Any]]) -> None:
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" width="780" height="390" viewBox="0 0 780 390">', '<rect width="100%" height="100%" fill="white"/>', '<text x="48" y="28" font-family="sans-serif" font-size="18" font-weight="bold">Held-out test confusion matrices</text>']
    for model_index, (name, result) in enumerate(metrics.items()):
        x0 = 70 + model_index * 370
        y0 = 85
        matrix = result["confusion_matrix"]
        maximum = max(matrix.values()) or 1
        cells = (("TN", matrix["tn"]), ("FP", matrix["fp"]), ("FN", matrix["fn"]), ("TP", matrix["tp"]))
        parts.append(f'<text x="{x0 + 70}" y="{y0 - 24}" font-family="sans-serif" font-size="14" font-weight="bold">{name}</text>')
        parts.append(f'<text x="{x0 + 100}" y="{y0 - 7}" font-family="sans-serif" font-size="11">Predicted</text>')
        parts.append(f'<text transform="translate({x0 - 8} {y0 + 100}) rotate(-90)" font-family="sans-serif" font-size="11">Actual</text>')
        for cell_index, (label, value) in enumerate(cells):
            row, column = divmod(cell_index, 2)
            x = x0 + column * 120
            y = y0 + row * 100
            intensity = int(245 - (value / maximum) * 130)
            parts.append(f'<rect x="{x}" y="{y}" width="112" height="92" fill="rgb({intensity},{intensity},{intensity})" stroke="#555555"/>')
            parts.append(f'<text x="{x + 12}" y="{y + 25}" font-family="sans-serif" font-size="12">{label}</text>')
            parts.append(f'<text x="{x + 47}" y="{y + 58}" font-family="sans-serif" font-size="24" font-weight="bold">{value}</text>')
        parts.append(f'<text x="{x0 + 18}" y="{y0 + 225}" font-family="sans-serif" font-size="11">Rows: 0 normal, 1 anomalous</text>')
    parts.append("</svg>")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(parts) + "\n", encoding="utf-8", newline="\n")


def evaluate(prepared_root: Path, modeling_root: Path, output_root: Path) -> dict[str, Any]:
    context = preflight(prepared_root, modeling_root)
    X_test, y_test, provenance = _load_test_split(context["prepared_root"])
    context["test_rows_loaded"] = True
    scores: dict[str, np.ndarray] = {}
    thresholds: dict[str, float] = {}
    for name in MODEL_NAMES:
        pipeline = context["pipelines"][name]
        config = context["configs"][name]
        if name == "random_forest":
            estimator = pipeline.named_steps["random_forest"]
            anomaly_index = list(estimator.classes_).index(1)
            score = pipeline.predict_proba(X_test)[:, anomaly_index]
        else:
            score = -pipeline.named_steps["isolation_forest"].score_samples(X_test)
        if not np.isfinite(score).all():
            raise PreparationError(f"non-finite held-out scores from {name}")
        scores[name] = np.asarray(score, dtype=np.float64)
        thresholds[name] = float(config["threshold"])

    metrics: dict[str, Any] = {}
    predictions: dict[str, np.ndarray] = {}
    validation_report = _read_json(context["modeling_root"] / "validation_metrics.json")
    for name in MODEL_NAMES:
        predictions[name] = apply_frozen_threshold(scores[name], thresholds[name])
        validation_metrics = dict(validation_report[name]["validation_metrics"])
        validation_matrix = validation_metrics["confusion_matrix"]
        validation_metrics["specificity"] = (
            validation_matrix["tn"] / (validation_matrix["tn"] + validation_matrix["fp"])
            if validation_matrix["tn"] + validation_matrix["fp"] else 0.0
        )
        metrics[name] = {
            "validation_metrics": validation_metrics,
            "test_metrics": calculate_metrics(y_test, scores[name], thresholds[name]),
            "per_scenario": _per_scenario(y_test, scores[name], thresholds[name], provenance),
            "parameters": context["configs"][name]["parameters"],
            "threshold": thresholds[name],
        }
        validation_metrics = metrics[name]["validation_metrics"]
        metrics[name]["validation_to_test_difference"] = {
            metric: (metrics[name]["test_metrics"][metric] - validation_metrics[metric])
            for metric in METRIC_NAMES
        }

    prediction_header = (
        "dataset_row_index", "scenario_id", "logical_plan_group_id", "scheduler_revision",
        "ground_truth_label", "random_forest_score", "random_forest_predicted_label",
        "isolation_forest_score", "isolation_forest_predicted_label",
    )
    prediction_rows = []
    incorrect_rows = []
    for index, row in enumerate(provenance):
        prediction = {
            "dataset_row_index": row["dataset_row_index"],
            "scenario_id": row["scenario_id"],
            "logical_plan_group_id": row["logical_plan_group_id"],
            "scheduler_revision": row["scheduler_revision"],
            "ground_truth_label": INT_TO_CLASS[int(y_test[index])],
            "random_forest_score": float(scores["random_forest"][index]),
            "random_forest_predicted_label": INT_TO_CLASS[int(predictions["random_forest"][index])],
            "isolation_forest_score": float(scores["isolation_forest"][index]),
            "isolation_forest_predicted_label": INT_TO_CLASS[int(predictions["isolation_forest"][index])],
        }
        prediction_rows.append(prediction)
        for name in MODEL_NAMES:
            if predictions[name][index] != y_test[index]:
                incorrect_rows.append({
                    "model": name,
                    "dataset_row_index": row["dataset_row_index"],
                    "scenario_id": row["scenario_id"],
                    "logical_plan_group_id": row["logical_plan_group_id"],
                    "scheduler_revision": row["scheduler_revision"],
                    "ground_truth_label": INT_TO_CLASS[int(y_test[index])],
                    "score": float(scores[name][index]),
                    "threshold": thresholds[name],
                    "predicted_label": INT_TO_CLASS[int(predictions[name][index])],
                    "error_type": "false_positive" if y_test[index] == 0 else "false_negative",
                })

    output_root = output_root.resolve()
    _write_json(output_root / "test_metrics.json", metrics)
    _write_csv(output_root / "test_predictions.csv", prediction_header, prediction_rows)
    _write_csv(output_root / "incorrect_classifications.csv", tuple(incorrect_rows[0].keys()) if incorrect_rows else ("model", "dataset_row_index", "scenario_id", "logical_plan_group_id", "scheduler_revision", "ground_truth_label", "score", "threshold", "predicted_label", "error_type"), incorrect_rows)
    _write_csv(
        output_root / "validation_test_comparison.csv",
        ("model", "metric", "validation", "test", "test_minus_validation"),
        ({"model": name, "metric": metric, "validation": metrics[name]["validation_metrics"][metric], "test": metrics[name]["test_metrics"][metric], "test_minus_validation": metrics[name]["validation_to_test_difference"][metric]} for name in MODEL_NAMES for metric in METRIC_NAMES),
    )
    chart_metrics = {name: metrics[name]["test_metrics"] for name in MODEL_NAMES}
    _write_metric_svg(output_root / "test_metric_comparison.svg", chart_metrics)
    _write_confusion_svg(output_root / "test_confusion_matrices.svg", chart_metrics)
    _write_curve_svg(output_root / "test_roc_curves.svg", {name: _curve_points(y_test, scores[name], "roc") for name in MODEL_NAMES}, "Held-out test ROC curves", "False-positive rate", "True-positive rate", 0.0)
    _write_curve_svg(output_root / "test_precision_recall_curves.svg", {name: _curve_points(y_test, scores[name], "pr") for name in MODEL_NAMES}, "Held-out test precision-recall curves", "Recall", "Precision", None)

    manifest = {
        "schema_version": EVALUATION_SCHEMA_VERSION,
        "evaluation_version": "phase-11.9/1.0.0",
        "prepared_dataset": str(context["prepared_root"]),
        "modeling_artifacts": str(context["modeling_root"]),
        "dataset_manifest_sha256": sha256_file(context["prepared_root"] / "manifest.json"),
        "split_manifest_sha256": sha256_file(context["prepared_root"] / "split_manifest.json"),
        "frozen_artifact_sha256": context["artifact_hashes"],
        "dependencies": context["dependencies"],
        "feature_columns": list(FEATURE_COLUMNS),
        "predictor_policy": "features.csv only; IDs, scenarios, timestamps, labels, and provenance are reporting fields only",
        "test_partition": {"windows": 120, "groups": 12, "normal": 60, "anomalous": 60, "opened_after_preflight": True},
        "frozen_models_loaded_without_fit": True,
        "threshold_source": "modeling/<model>/config.json exact persisted float",
        "primary_candidate": {"model": "random_forest", "basis": "selected before test evaluation from validation results", "changed_by_test": False},
        "limitations": [
            "Controlled experimental data; results do not establish production-level generalization.",
            "The held-out test partition contains only 12 independent groups.",
            "Training contains mixed scheduler revisions, limiting comparability and exact regeneration.",
            "Identical feature vectors with conflicting labels were retained.",
            "server_error_ratio is constant and was retained for schema compatibility.",
            "Generalization to real production traffic is limited and untested here.",
        ],
        "test_values_loaded_after_preflight": context["test_rows_loaded"],
    }
    _write_json(output_root / "evaluation_manifest.json", manifest)
    _write_json(output_root / "evaluation_summary.json", {"test_metrics": metrics, "incorrect_classification_count": len(incorrect_rows), "primary_candidate": manifest["primary_candidate"]})
    return {"manifest": manifest, "metrics": metrics, "incorrect_rows": incorrect_rows, "output_root": str(output_root)}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared", type=Path, default=Path("experiments/dataset_collection/main-collection/prepared"))
    parser.add_argument("--modeling", type=Path, default=Path("experiments/dataset_collection/main-collection/modeling"))
    parser.add_argument("--output", type=Path, default=Path("experiments/dataset_collection/main-collection/test-evaluation"))
    args = parser.parse_args(argv)
    result = evaluate(args.prepared, args.modeling, args.output)
    print(json.dumps({"output_root": result["output_root"], "test_metrics": {name: result["metrics"][name]["test_metrics"] for name in MODEL_NAMES}}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
