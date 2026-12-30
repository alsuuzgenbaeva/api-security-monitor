"""Reproducible Phase 11.7/11.8 model fitting and validation.

Only the prepared train and validation partitions are loaded as observations.
The test partition is checked structurally (headers and row counts) but is not
loaded, scored, used for selection, or inspected for label-dependent analysis.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import platform
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline

from experiments.dataset_collection.prepare_dataset import (
    FEATURE_COLUMNS,
    FEATURE_HEADER,
    PreparationError,
    sha256_file,
)


MODEL_EXPERIMENT_SCHEMA_VERSION = "model-training/1.0.0"
RANDOM_SEED = 20261230
CLASS_TO_INT = {"normal": 0, "anomalous": 1}
INT_TO_CLASS = {value: key for key, value in CLASS_TO_INT.items()}
REQUIRED_PROVENANCE_COLUMNS = {
    "dataset_row_index",
    "scenario_id",
    "logical_plan_group_id",
    "scheduler_revision",
    "split_name",
}
SPLIT_EXPECTATIONS = {
    "train": {"row_count": 360, "group_count": 36},
    "validation": {"row_count": 120, "group_count": 12},
    "test": {"row_count": 120, "group_count": 12},
}
SELECTION_CRITERIA = {
    "threshold": [
        "maximize validation F1",
        "then minimize validation false-positive rate",
        "then maximize validation precision",
        "then choose the lower numeric threshold",
    ],
    "model": [
        "maximize validation F1 after threshold selection",
        "then minimize validation false-positive rate",
        "then maximize validation ROC-AUC",
        "then maximize validation average precision",
        "then use deterministic parameter ordering",
    ],
}
SEARCH_SPACES = {
    "random_forest": {
        "candidate_count": 4,
        "justification": "Four deterministic shallow/deeper and leaf-size variants keep selection small while testing capacity and smoothing.",
        "candidates": [
            {"n_estimators": 200, "max_depth": None, "min_samples_leaf": 1, "max_features": "sqrt"},
            {"n_estimators": 200, "max_depth": 12, "min_samples_leaf": 1, "max_features": "sqrt"},
            {"n_estimators": 400, "max_depth": None, "min_samples_leaf": 2, "max_features": "sqrt"},
            {"n_estimators": 400, "max_depth": 12, "min_samples_leaf": 2, "max_features": "sqrt"},
        ],
    },
    "isolation_forest": {
        "candidate_count": 4,
        "justification": "Four deterministic forest-size and subsample variants test stability versus local subsampling without tuning contamination or using held-out test data.",
        "candidates": [
            {"n_estimators": 200, "max_samples": "auto", "max_features": 1.0},
            {"n_estimators": 200, "max_samples": 0.8, "max_features": 1.0},
            {"n_estimators": 400, "max_samples": "auto", "max_features": 1.0},
            {"n_estimators": 400, "max_samples": 0.8, "max_features": 1.0},
        ],
    },
}


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PreparationError(f"cannot read JSON: {path}") from exc
    if not isinstance(value, dict):
        raise PreparationError(f"JSON object required: {path}")
    return value


def _write_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def _read_csv(path: Path, expected_header: Sequence[str] | None = None) -> list[dict[str, str]]:
    try:
        with path.open(newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            header = tuple(reader.fieldnames or ())
            rows = list(reader)
    except (OSError, csv.Error) as exc:
        raise PreparationError(f"cannot read CSV: {path}") from exc
    if expected_header is not None and header != tuple(expected_header):
        raise PreparationError(f"CSV header mismatch at {path}: {header}")
    if any(None in row for row in rows):
        raise PreparationError(f"CSV row has extra fields: {path}")
    return rows


def _csv_header_and_count(path: Path, expected_header: Sequence[str] | None) -> int:
    try:
        with path.open(newline="", encoding="utf-8") as handle:
            reader = csv.reader(handle)
            header = tuple(next(reader))
            count = sum(1 for _ in reader)
    except (OSError, csv.Error, StopIteration) as exc:
        raise PreparationError(f"cannot inspect CSV: {path}") from exc
    if expected_header is not None and header != tuple(expected_header):
        raise PreparationError(f"CSV header mismatch at {path}: {header}")
    return count


def _write_csv(path: Path, header: Sequence[str], rows: Iterable[Mapping[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=header, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def verify_prepared_dataset(prepared_root: Path) -> dict[str, Any]:
    """Verify manifests, source hashes, and split structure without loading test values."""

    prepared_root = prepared_root.resolve()
    manifest = _read_json(prepared_root / "manifest.json")
    split_manifest = _read_json(prepared_root / "split_manifest.json")
    if tuple(manifest.get("feature_contract", {}).get("columns", ())) != FEATURE_COLUMNS:
        raise PreparationError("prepared manifest does not contain the exact feature contract")
    if tuple(split_manifest.get("feature_columns", ())) != FEATURE_COLUMNS:
        raise PreparationError("prepared split manifest does not contain the exact feature contract")
    if not split_manifest.get("held_out_protection", {}).get("test_performance_evaluation_performed") is False:
        raise PreparationError("prepared manifest does not confirm held-out test protection")

    collection_root = prepared_root.parent
    source_hashes: dict[str, bool] = {}
    for artifact in manifest.get("source", {}).get("source_artifacts", []):
        relative = Path(str(artifact["path"]))
        source = collection_root / relative
        if not source.is_file():
            raise PreparationError(f"missing source artifact: {source}")
        actual = sha256_file(source)
        expected = str(artifact.get("sha256", ""))
        source_hashes[str(relative).replace("\\", "/")] = actual == expected
        if actual != expected:
            raise PreparationError(f"source hash mismatch: {source}")

    split_files = {
        "train": prepared_root / "train",
        "validation": prepared_root / "validation",
        "test": prepared_root / "test",
    }
    observed_counts: dict[str, int] = {}
    for split, directory in split_files.items():
        expected = SPLIT_EXPECTATIONS[split]
        feature_count = _csv_header_and_count(directory / "features.csv", FEATURE_COLUMNS)
        label_count = _csv_header_and_count(directory / "labels.csv", ("dataset_row_index", "ground_truth_label"))
        provenance_count = _csv_header_and_count(directory / "provenance.csv", None)  # header checked below
        with (directory / "provenance.csv").open(newline="", encoding="utf-8") as handle:
            provenance_header = tuple(next(csv.reader(handle)))
        if not REQUIRED_PROVENANCE_COLUMNS.issubset(provenance_header):
            raise PreparationError(f"provenance metadata columns missing in {directory}")
        if len({feature_count, label_count, provenance_count}) != 1:
            raise PreparationError(f"split row counts do not correspond: {split}")
        if feature_count != expected["row_count"]:
            raise PreparationError(f"unexpected {split} row count: {feature_count}")
        observed_counts[split] = feature_count
        if split_manifest.get("splits", {}).get(split, {}).get("row_count") != feature_count:
            raise PreparationError(f"split manifest row count mismatch: {split}")
        if split_manifest.get("splits", {}).get(split, {}).get("logical_group_count") != expected["group_count"]:
            raise PreparationError(f"split manifest group count mismatch: {split}")
    if sum(observed_counts.values()) != 600:
        raise PreparationError(f"prepared observations are not 600: {observed_counts}")
    return {
        "manifest": manifest,
        "split_manifest": split_manifest,
        "source_hashes_verified": all(source_hashes.values()),
        "source_hashes": source_hashes,
        "observed_split_counts": observed_counts,
    }


def _load_split(prepared_root: Path, split: str) -> tuple[np.ndarray, np.ndarray, list[dict[str, str]]]:
    if split not in {"train", "validation"}:
        raise PreparationError("only train and validation observations may be loaded during this phase")
    directory = prepared_root / split
    feature_rows = _read_csv(directory / "features.csv", FEATURE_HEADER)
    label_rows = _read_csv(directory / "labels.csv", ("dataset_row_index", "ground_truth_label"))
    provenance_rows = _read_csv(directory / "provenance.csv")
    if len(feature_rows) != len(label_rows) or len(feature_rows) != len(provenance_rows):
        raise PreparationError(f"row correspondence failed in {split}")
    if not REQUIRED_PROVENANCE_COLUMNS.issubset(provenance_rows[0].keys() if provenance_rows else set()):
        raise PreparationError(f"missing provenance columns in {split}")
    values: list[list[float]] = []
    labels: list[int] = []
    observed_indices: list[int] = []
    for index, (feature, label, provenance) in enumerate(zip(feature_rows, label_rows, provenance_rows), start=1):
        if label.get("dataset_row_index") != provenance.get("dataset_row_index"):
            raise PreparationError(f"row correspondence failed in {split}: {index}")
        try:
            observed_indices.append(int(label["dataset_row_index"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise PreparationError(f"invalid dataset row index in {split}: {index}") from exc
        if label.get("ground_truth_label") not in CLASS_TO_INT:
            raise PreparationError(f"invalid class label in {split}: {index}")
        if provenance.get("split_name") != split:
            raise PreparationError(f"provenance split mismatch in {split}: {index}")
        row_values: list[float] = []
        for feature_name in FEATURE_COLUMNS:
            try:
                parsed = float(feature[feature_name])
            except (KeyError, TypeError, ValueError) as exc:
                raise PreparationError(f"non-numeric feature in {split}: {index}") from exc
            if not math.isfinite(parsed):
                raise PreparationError(f"non-finite feature in {split}: {index}")
            row_values.append(parsed)
        values.append(row_values)
        labels.append(CLASS_TO_INT[label["ground_truth_label"]])
    if observed_indices and observed_indices != list(range(observed_indices[0], observed_indices[0] + len(observed_indices))):
        raise PreparationError(f"label indices are not contiguous in {split}")
    matrix = np.asarray(values, dtype=np.float64)
    target = np.asarray(labels, dtype=np.int8)
    if matrix.shape != (len(feature_rows), len(FEATURE_COLUMNS)):
        raise PreparationError(f"unexpected feature matrix shape in {split}: {matrix.shape}")
    if not np.isfinite(matrix).all():
        raise PreparationError(f"non-finite feature matrix in {split}")
    return matrix, target, provenance_rows


def _metrics(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> dict[str, Any]:
    predicted = (scores >= threshold).astype(np.int8)
    tn, fp, fn, tp = (int(value) for value in confusion_matrix(y_true, predicted, labels=[0, 1]).ravel())
    roc_auc = float(roc_auc_score(y_true, scores)) if len(np.unique(y_true)) == 2 else None
    average_precision = float(average_precision_score(y_true, scores)) if int(np.sum(y_true)) > 0 else None
    return {
        "accuracy": float(accuracy_score(y_true, predicted)),
        "precision": float(precision_score(y_true, predicted, zero_division=0)),
        "recall": float(recall_score(y_true, predicted, zero_division=0)),
        "f1": float(f1_score(y_true, predicted, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if tn + fp else 0.0,
        "roc_auc": roc_auc,
        "average_precision": average_precision,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "threshold": float(threshold),
        "predicted_anomalous_count": int(predicted.sum()),
    }


def select_threshold(scores: Sequence[float], y_true: Sequence[int]) -> tuple[float, dict[str, Any]]:
    """Select a threshold using validation labels and the declared tie-breaks."""

    score_array = np.asarray(scores, dtype=np.float64)
    target = np.asarray(y_true, dtype=np.int8)
    if score_array.ndim != 1 or target.ndim != 1 or len(score_array) != len(target) or not len(score_array):
        raise PreparationError("scores and labels must be non-empty aligned vectors")
    if not np.isfinite(score_array).all() or set(np.unique(target)) != {0, 1}:
        raise PreparationError("threshold selection requires finite scores and both classes")
    unique = np.unique(score_array)
    candidates = np.concatenate(([np.nextafter(unique[0], -np.inf)], unique, [np.nextafter(unique[-1], np.inf)]))
    results = []
    for threshold in candidates:
        result = _metrics(target, score_array, float(threshold))
        results.append(((-result["f1"], result["false_positive_rate"], -result["precision"], float(threshold)), float(threshold), result))
    _, selected_threshold, selected_metrics = min(results, key=lambda item: item[0])
    return selected_threshold, selected_metrics


def orient_isolation_scores(raw_scores: Sequence[float]) -> np.ndarray:
    """Convert sklearn's high-normal score convention to high-anomaly evidence."""

    raw = np.asarray(raw_scores, dtype=np.float64)
    if not np.isfinite(raw).all():
        raise PreparationError("Isolation Forest returned a non-finite score")
    return -raw


def _parameter_key(parameters: Mapping[str, Any]) -> str:
    return json.dumps(parameters, sort_keys=True, separators=(",", ":"))


def _model_choice_key(candidate: Mapping[str, Any]) -> tuple[Any, ...]:
    metrics = candidate["metrics"]
    return (
        -metrics["f1"],
        metrics["false_positive_rate"],
        -(metrics["roc_auc"] if metrics["roc_auc"] is not None else -1.0),
        -(metrics["average_precision"] if metrics["average_precision"] is not None else -1.0),
        _parameter_key(candidate["parameters"]),
    )


def _fit_rf_pipeline(parameters: Mapping[str, Any], seed: int) -> Pipeline:
    classifier = RandomForestClassifier(
        random_state=seed,
        n_jobs=1,
        class_weight=None,
        **dict(parameters),
    )
    return Pipeline([("random_forest", classifier)])


def _fit_if_pipeline(parameters: Mapping[str, Any], seed: int) -> Pipeline:
    detector = IsolationForest(random_state=seed, n_jobs=1, contamination="auto", **dict(parameters))
    return Pipeline([("isolation_forest", detector)])


def _fit_and_select_rf(X_train: np.ndarray, y_train: np.ndarray, X_validation: np.ndarray, y_validation: np.ndarray, seed: int) -> dict[str, Any]:
    grid = tuple(SEARCH_SPACES["random_forest"]["candidates"])
    candidates = []
    for parameters in grid:
        pipeline = _fit_rf_pipeline(parameters, seed)
        pipeline.fit(X_train, y_train)
        anomaly_index = list(pipeline.named_steps["random_forest"].classes_).index(1)
        scores = pipeline.predict_proba(X_validation)[:, anomaly_index]
        threshold, metrics = select_threshold(scores, y_validation)
        candidates.append({"parameters": dict(parameters), "pipeline": pipeline, "scores": scores, "threshold": threshold, "metrics": metrics})
    return min(candidates, key=_model_choice_key)


def fit_isolation_forest_normal_only(X_train: np.ndarray, y_train: np.ndarray, parameters: Mapping[str, Any], seed: int) -> Pipeline:
    """Fit Isolation Forest after enforcing the normal-only training contract."""

    if len(X_train) != len(y_train) or set(np.unique(y_train)) - {0, 1}:
        raise PreparationError("invalid training labels for Isolation Forest")
    if not np.all(np.asarray(y_train) == 0):
        raise PreparationError("Isolation Forest training input contains anomalous observations")
    pipeline = _fit_if_pipeline(parameters, seed)
    pipeline.fit(X_train, y_train)
    return pipeline


def _fit_and_select_if(X_train: np.ndarray, y_train: np.ndarray, X_validation: np.ndarray, y_validation: np.ndarray, seed: int) -> dict[str, Any]:
    normal_mask = y_train == CLASS_TO_INT["normal"]
    X_normal = X_train[normal_mask]
    y_normal = y_train[normal_mask]
    if len(X_normal) != 180 or len(X_normal) == len(X_train):
        raise PreparationError(f"unexpected normal-only training count: {len(X_normal)}")
    grid = tuple(SEARCH_SPACES["isolation_forest"]["candidates"])
    candidates = []
    for parameters in grid:
        pipeline = fit_isolation_forest_normal_only(X_normal, y_normal, parameters, seed)
        raw_scores = pipeline.named_steps["isolation_forest"].score_samples(X_validation)
        scores = orient_isolation_scores(raw_scores)
        threshold, metrics = select_threshold(scores, y_validation)
        candidates.append({"parameters": dict(parameters), "pipeline": pipeline, "scores": scores, "threshold": threshold, "metrics": metrics})
    selected = min(candidates, key=_model_choice_key)
    selected["normal_training_count"] = int(len(X_normal))
    selected["all_training_count"] = int(len(X_train))
    return selected


def _scenario_metrics(y_true: np.ndarray, scores: np.ndarray, threshold: float, provenance: Sequence[Mapping[str, str]]) -> dict[str, Any]:
    groups: dict[str, list[int]] = {}
    for index, row in enumerate(provenance):
        groups.setdefault(row["scenario_id"], []).append(index)
    return {
        scenario: _metrics(y_true[indices], scores[indices], threshold)
        for scenario, indices in sorted(groups.items())
    }


def _scheduler_counts(provenance: Sequence[Mapping[str, str]]) -> dict[str, dict[str, int]]:
    window_counts = Counter(row["scheduler_revision"] for row in provenance)
    group_counts: dict[str, set[str]] = {}
    for row in provenance:
        group_counts.setdefault(row["scheduler_revision"], set()).add(row["logical_plan_group_id"])
    return {
        "window_counts": dict(sorted(window_counts.items())),
        "group_counts": {key: len(value) for key, value in sorted(group_counts.items())},
    }


def _write_svg(path: Path, metrics: Mapping[str, Mapping[str, Any]]) -> None:
    names = list(metrics)
    metric_names = ("f1", "roc_auc", "average_precision")
    width, height = 760, 360
    left, top, chart_width, chart_height = 100, 40, 600, 230
    bar_width = 32
    gap = 24
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">', '<rect width="100%" height="100%" fill="white"/>', '<text x="100" y="24" font-family="sans-serif" font-size="16">Validation metrics (selection set)</text>']
    for tick in range(6):
        y = top + chart_height - (chart_height * tick / 5)
        value = tick / 5
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left + chart_width}" y2="{y:.1f}" stroke="#dddddd"/>')
        parts.append(f'<text x="{left - 30}" y="{y + 4:.1f}" font-family="sans-serif" font-size="11">{value:.1f}</text>')
    colors = ("#3366cc", "#dc3912", "#ff9900")
    cluster_width = len(metric_names) * bar_width + (len(metric_names) - 1) * 6
    for model_index, name in enumerate(names):
        x0 = left + 70 + model_index * 260
        for metric_index, metric_name in enumerate(metric_names):
            value = max(0.0, min(1.0, float(metrics[name][metric_name])))
            x = x0 + metric_index * (bar_width + 6)
            bar_height = chart_height * value
            y = top + chart_height - bar_height
            parts.append(f'<rect x="{x}" y="{y:.1f}" width="{bar_width}" height="{bar_height:.1f}" fill="{colors[metric_index]}"/>')
            parts.append(f'<text x="{x + 2}" y="{top + chart_height + 18}" font-family="sans-serif" font-size="10">{metric_name.replace("average_precision", "AP").replace("roc_auc", "AUC").upper()}</text>')
        parts.append(f'<text x="{x0 + cluster_width / 2 - 30}" y="{top + chart_height + 42}" font-family="sans-serif" font-size="12">{name}</text>')
    parts.append('</svg>')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(parts) + "\n", encoding="utf-8", newline="\n")


def run_experiment(prepared_root: Path, output_root: Path, seed: int = RANDOM_SEED) -> dict[str, Any]:
    """Fit both models and produce validation-only artifacts."""

    prepared_root = prepared_root.resolve()
    output_root = output_root.resolve()
    verification = verify_prepared_dataset(prepared_root)
    X_train, y_train, train_provenance = _load_split(prepared_root, "train")
    X_validation, y_validation, validation_provenance = _load_split(prepared_root, "validation")
    train_groups = {row["logical_plan_group_id"] for row in train_provenance}
    validation_groups = {row["logical_plan_group_id"] for row in validation_provenance}
    if train_groups & validation_groups:
        raise PreparationError("train and validation logical groups overlap")
    if X_train.shape != (360, len(FEATURE_COLUMNS)) or X_validation.shape != (120, len(FEATURE_COLUMNS)):
        raise PreparationError("unexpected train or validation shape")
    if np.bincount(y_train, minlength=2).tolist() != [180, 180] or np.bincount(y_validation, minlength=2).tolist() != [60, 60]:
        raise PreparationError("unexpected class balance")

    selected_rf = _fit_and_select_rf(X_train, y_train, X_validation, y_validation, seed)
    selected_if = _fit_and_select_if(X_train, y_train, X_validation, y_validation, seed)
    models = {"random_forest": selected_rf, "isolation_forest": selected_if}

    for name, selected in models.items():
        model_dir = output_root / name
        model_dir.mkdir(parents=True, exist_ok=True)
        joblib.dump(selected["pipeline"], model_dir / "model.joblib", compress=3)
        config = {
            "model": name,
            "random_seed": seed,
            "feature_columns": list(FEATURE_COLUMNS),
            "parameters": selected["parameters"],
            "search_space": SEARCH_SPACES[name],
            "threshold": selected["threshold"],
            "score_orientation": "higher score means stronger anomaly evidence",
            "training_row_count": selected.get("all_training_count", len(X_train)),
            "normal_training_row_count": selected.get("normal_training_count", int((y_train == 0).sum())),
            "validation_row_count": len(X_validation),
            "selection_criteria": SELECTION_CRITERIA,
        }
        _write_json(model_dir / "config.json", config)

    comparison: dict[str, Any] = {}
    for name, selected in models.items():
        comparison[name] = {
            "validation_metrics": selected["metrics"],
            "per_scenario": _scenario_metrics(y_validation, selected["scores"], selected["threshold"], validation_provenance),
            "parameters": selected["parameters"],
            "threshold": selected["threshold"],
        }
    _write_json(output_root / "validation_metrics.json", comparison)
    prediction_header = (
        "dataset_row_index", "scenario_id", "ground_truth_label",
        "random_forest_score", "random_forest_predicted_label",
        "isolation_forest_score", "isolation_forest_predicted_label",
    )
    prediction_rows = []
    for index, row in enumerate(validation_provenance):
        rf_score = float(selected_rf["scores"][index])
        if_score = float(selected_if["scores"][index])
        prediction_rows.append({
            "dataset_row_index": row["dataset_row_index"],
            "scenario_id": row["scenario_id"],
            "ground_truth_label": INT_TO_CLASS[int(y_validation[index])],
            "random_forest_score": rf_score,
            "random_forest_predicted_label": INT_TO_CLASS[int(rf_score >= selected_rf["threshold"])],
            "isolation_forest_score": if_score,
            "isolation_forest_predicted_label": INT_TO_CLASS[int(if_score >= selected_if["threshold"])],
        })
    _write_csv(output_root / "validation_predictions.csv", prediction_header, prediction_rows)
    _write_csv(
        output_root / "comparison.csv",
        ("model", "accuracy", "precision", "recall", "f1", "false_positive_rate", "roc_auc", "average_precision", "threshold"),
        ({"model": name, **{key: comparison[name]["validation_metrics"][key] for key in ("accuracy", "precision", "recall", "f1", "false_positive_rate", "roc_auc", "average_precision", "threshold")}} for name in models),
    )
    _write_svg(output_root / "validation_comparison.svg", {name: selected["metrics"] for name, selected in models.items()})

    train_eda = _read_json(prepared_root / "eda" / "train" / "eda.json")
    split_manifest = verification["split_manifest"]
    dependency_versions = {
        "python": platform.python_version(),
        "numpy": np.__version__,
        "scikit_learn": sklearn.__version__,
        "joblib": joblib.__version__,
    }
    _write_json(output_root / "dependencies.json", dependency_versions)
    _write_json(output_root / "feature_schema.json", {"schema": "api-behavior-window/1.0.0", "columns": list(FEATURE_COLUMNS), "predictor_source": "features.csv only"})
    manifest = {
        "schema_version": MODEL_EXPERIMENT_SCHEMA_VERSION,
        "model_version": "phase-11.7-11.8/1.0.0",
        "dataset_version": verification["manifest"].get("schema_version"),
        "schema_versions": {
            "model_experiment": MODEL_EXPERIMENT_SCHEMA_VERSION,
            "prepared_dataset": verification["manifest"].get("schema_version"),
            "source_dataset": verification["manifest"].get("source", {}).get("dataset_schema_version"),
            "feature_schema": verification["manifest"].get("source", {}).get("feature_schema"),
            "checkpoint": verification["manifest"].get("collection_provenance", {}).get("checkpoint_schema_version"),
            "plan": verification["manifest"].get("collection_provenance", {}).get("plan_schema_version"),
        },
        "collection_provenance": {
            "source_commit": verification["manifest"].get("source", {}).get("source_commit"),
            "master_seed": verification["manifest"].get("source", {}).get("master_seed"),
            "collection_root": verification["manifest"].get("source", {}).get("collection_root"),
            "target_valid_windows": verification["manifest"].get("source", {}).get("target_valid_windows"),
            "replacement_actual_group_count": verification["manifest"].get("collection_provenance", {}).get("replacement_actual_group_count"),
        },
        "prepared_dataset": str(prepared_root),
        "source_manifest_sha256": sha256_file(prepared_root / "manifest.json"),
        "split_manifest_sha256": sha256_file(prepared_root / "split_manifest.json"),
        "source_hashes_verified": verification["source_hashes_verified"],
        "source_hashes": verification["source_hashes"],
        "feature_columns": list(FEATURE_COLUMNS),
        "predictor_policy": "features.csv only; labels, IDs, scenarios, timestamps, and provenance are never model predictors",
        "random_seed": seed,
        "training_counts": {"all_windows": len(X_train), "normal_windows_for_isolation_forest": int((y_train == 0).sum()), "anomalous_windows_excluded_from_isolation_forest": int((y_train == 1).sum())},
        "validation_counts": {"windows": len(X_validation), "normal": int((y_validation == 0).sum()), "anomalous": int((y_validation == 1).sum()), "groups": len(validation_groups)},
        "prepared_split_counts": {**verification["observed_split_counts"], "total": sum(verification["observed_split_counts"].values())},
        "hyperparameter_search": SEARCH_SPACES,
        "test_partition": {"structural_check_only": True, "used_for_training": False, "used_for_selection": False, "used_for_evaluation": False},
        "selection_criteria": SELECTION_CRITERIA,
        "scheduler_revision_distribution": {
            "train": _scheduler_counts(train_provenance),
            "validation": _scheduler_counts(validation_provenance),
            "test": split_manifest["splits"]["test"].get("scheduler_revision_counts", {}),
        },
        "limitations": {
            "constant_features": train_eda.get("constant_features", []),
            "identical_training_vectors": train_eda.get("identical_feature_vectors", []),
            "conflicting_identical_training_vectors": [item for item in train_eda.get("identical_feature_vectors", []) if item.get("label_conflict")],
            "mixed_scheduler_revisions": "Earlier and newer scheduler markers are mixed; timing-sensitive feature comparability and exact regeneration are limited.",
            "future_sensitivity_analysis": "After configurations are frozen, compare validation-only predictions by scheduler marker and scenario, retaining all groups; subgroup sizes are small.",
            "generalization": "Validation metrics are selection-set results and do not establish production-level generalization.",
            "observation_policy": "Identical or difficult observations were retained; no observations were removed to improve metrics.",
        },
        "training_only_eda": {
            "constant_features": train_eda.get("constant_features", []),
            "class_range_separation": train_eda.get("class_range_separation", []),
            "synthetic_data_shortcuts": train_eda.get("synthetic_data_shortcuts", {}),
            "analysis_scope": "train",
        },
        "dependencies": dependency_versions,
        "held_out_protection": {
            "test_values_loaded": False,
            "test_labels_loaded": False,
            "test_eda_performed": False,
            "test_threshold_selection": False,
            "test_evaluation": False,
        },
    }
    _write_json(output_root / "manifest.json", manifest)
    _write_json(output_root / "validation_summary.json", {"comparison": comparison, "selection_criteria": SELECTION_CRITERIA, "note": "Validation is used for configuration and threshold selection; held-out test evaluation is deferred."})
    return {"manifest": manifest, "comparison": comparison, "output_root": str(output_root)}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared", type=Path, default=Path("experiments/dataset_collection/main-collection/prepared"))
    parser.add_argument("--output", type=Path, default=Path("experiments/dataset_collection/main-collection/modeling"))
    parser.add_argument("--seed", type=int, default=RANDOM_SEED)
    args = parser.parse_args(argv)
    result = run_experiment(args.prepared, args.output, args.seed)
    print(json.dumps({"output_root": result["output_root"], "models": result["comparison"]}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
