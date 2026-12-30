"""Prepare the Phase 11.5 collection for reproducible, leakage-safe modeling.

The source collection is treated as immutable.  This module only reads the
consolidated collection, resolves replacement groups through the collection
checkpoint, writes deterministic split artifacts, and computes EDA from the
training split.

No model fitting, feature selection, threshold selection, or held-out feature
analysis belongs here.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


PREPARATION_SCHEMA_VERSION = "dataset-preparation/1.0.0"
EDA_SCHEMA_VERSION = "training-only-eda/1.0.0"
DATASET_SCHEMA_VERSION = "behavior-dataset/1.0.0"
FEATURE_SCHEMA_ID = "api-behavior-window/1.0.0"

FEATURE_COLUMNS = (
    "request_count",
    "unique_path_count",
    "unique_path_ratio",
    "client_error_ratio",
    "server_error_ratio",
    "not_found_ratio",
    "post_ratio",
    "mean_duration_ms",
    "max_duration_ms",
    "std_duration_ms",
    "mean_interarrival_ms",
    "std_interarrival_ms",
)
INTEGER_FEATURES = frozenset({"request_count", "unique_path_count"})
CLASS_VALUES = frozenset({"normal", "anomalous"})
SPLIT_BATCHES = {
    "train": tuple(f"batch-{index:02d}" for index in range(1, 7)),
    "validation": tuple(f"batch-{index:02d}" for index in range(7, 9)),
    "test": tuple(f"batch-{index:02d}" for index in range(9, 11)),
}
SPLIT_ORDER = ("train", "validation", "test")

DATASET_HEADER = ("dataset_row_index", "dataset_schema_version", "ground_truth_label", *FEATURE_COLUMNS)
FEATURE_HEADER = FEATURE_COLUMNS
LABEL_HEADER = ("dataset_row_index", "ground_truth_label")
PROVENANCE_HEADER = (
    "dataset_row_index",
    "batch_id",
    "dataset_schema_version",
    "run_id",
    "run_group_id",
    "scenario_id",
    "behavior_class",
    "window_index",
    "window_start_utc",
    "window_end_utc",
    "persisted_request_count",
    "validation_status",
)


class PreparationError(ValueError):
    """Raised when collection inputs cannot satisfy the preparation contract."""


def _json_read(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PreparationError(f"cannot read JSON object: {path}") from exc
    if not isinstance(value, dict):
        raise PreparationError(f"JSON object required: {path}")
    return value


def _json_write(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _csv_read(path: Path, expected_header: Sequence[str] | None = None) -> list[dict[str, str]]:
    try:
        with path.open(newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            header = tuple(reader.fieldnames or ())
            rows = list(reader)
    except (OSError, csv.Error) as exc:
        raise PreparationError(f"cannot read CSV: {path}") from exc
    if len(header) != len(set(header)):
        raise PreparationError(f"duplicate CSV columns: {path}")
    if expected_header is not None and header != tuple(expected_header):
        raise PreparationError(
            f"CSV header mismatch in {path}: expected {tuple(expected_header)}, got {header}"
        )
    if any(None in row for row in rows):
        raise PreparationError(f"CSV row has more fields than the header: {path}")
    return rows


def _csv_write(path: Path, fieldnames: Sequence[str], rows: Iterable[Mapping[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise PreparationError(f"cannot hash source artifact: {path}") from exc
    return digest.hexdigest()


def _finite_float(value: str, field: str) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise PreparationError(f"{field} is not numeric: {value!r}") from exc
    if not math.isfinite(parsed):
        raise PreparationError(f"{field} is not finite: {value!r}")
    return parsed


def _integer(value: str, field: str) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise PreparationError(f"{field} is not an integer: {value!r}") from exc
    if str(parsed) != str(value).strip() and str(value).strip() not in {f"+{parsed}"}:
        raise PreparationError(f"{field} is not an integer-formatted value: {value!r}")
    return parsed


def validate_feature_values(rows: Sequence[Mapping[str, str]]) -> None:
    """Validate the numeric contract without inspecting labels or provenance."""

    for row_number, row in enumerate(rows, start=1):
        for feature in FEATURE_COLUMNS:
            value = row.get(feature, "")
            if not value.strip():
                raise PreparationError(f"missing feature {feature} at row {row_number}")
            if feature in INTEGER_FEATURES:
                parsed = _integer(value, f"{feature} at row {row_number}")
                if parsed < 0:
                    raise PreparationError(f"negative count {feature} at row {row_number}")
            else:
                _finite_float(value, f"{feature} at row {row_number}")


def validate_source_rows(
    dataset_rows: Sequence[Mapping[str, str]],
    feature_rows: Sequence[Mapping[str, str]],
    label_rows: Sequence[Mapping[str, str]],
    provenance_rows: Sequence[Mapping[str, str]],
) -> None:
    """Validate exact row correspondence and the immutable source schema."""

    counts = {"dataset": len(dataset_rows), "features": len(feature_rows), "labels": len(label_rows), "provenance": len(provenance_rows)}
    if len(set(counts.values())) != 1:
        raise PreparationError(f"source row counts do not correspond: {counts}")
    expected_indices = [str(index) for index in range(1, len(dataset_rows) + 1)]
    for name, rows in (
        ("dataset", dataset_rows),
        ("labels", label_rows),
        ("provenance", provenance_rows),
    ):
        indices = [row.get("dataset_row_index", "") for row in rows]
        if indices != expected_indices:
            raise PreparationError(f"{name} row indices are not contiguous and aligned")
    for index, (dataset, features, labels, provenance) in enumerate(
        zip(dataset_rows, feature_rows, label_rows, provenance_rows, strict=True), start=1
    ):
        if dataset.get("dataset_schema_version") != DATASET_SCHEMA_VERSION:
            raise PreparationError(f"unsupported dataset schema at row {index}")
        if provenance.get("dataset_schema_version") != DATASET_SCHEMA_VERSION:
            raise PreparationError(f"unsupported provenance schema at row {index}")
        if features != {feature: dataset[feature] for feature in FEATURE_COLUMNS}:
            raise PreparationError(f"feature matrix does not correspond at row {index}")
        if labels != {
            "dataset_row_index": dataset["dataset_row_index"],
            "ground_truth_label": dataset["ground_truth_label"],
        }:
            raise PreparationError(f"label file does not correspond at row {index}")
        if dataset.get("ground_truth_label") not in CLASS_VALUES:
            raise PreparationError(f"invalid ground-truth label at row {index}")
        if provenance.get("validation_status") != "valid":
            raise PreparationError(f"invalid provenance status at row {index}")
    validate_feature_values(dataset_rows)


def validate_feature_header(fieldnames: Sequence[str]) -> None:
    """Reject any model input that is not exactly the original feature contract."""

    if tuple(fieldnames) != FEATURE_HEADER:
        raise PreparationError(
            f"model feature columns must be exactly {FEATURE_HEADER}, got {tuple(fieldnames)}"
        )


def _plan_groups(plan: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    for batch in plan.get("batches", []):
        for group in batch.get("run_groups", []):
            group_id = str(group.get("run_group_id", ""))
            if not group_id or group_id in groups:
                raise PreparationError(f"duplicate or missing plan group: {group_id!r}")
            groups[group_id] = {
                "batch_id": str(batch.get("batch_id", "")),
                "scenario_id": str(group.get("scenario_id", "")),
                "ground_truth_label": str(group.get("ground_truth_label", "")),
                "seed": int(group.get("seed")),
            }
    if not groups:
        raise PreparationError("collection plan contains no groups")
    return groups


def resolve_logical_groups(
    plan: Mapping[str, Any], checkpoint: Mapping[str, Any]
) -> dict[str, str]:
    """Resolve actual accepted group IDs to immutable logical plan group IDs."""

    planned = _plan_groups(plan)
    actual_to_logical: dict[str, str] = {}
    logical_to_actual: dict[str, str] = {}
    for artifact in checkpoint.get("accepted_artifacts", []):
        actual = list(artifact.get("run_groups", []))
        logical = list(artifact.get("plan_run_groups", actual))
        if len(actual) != len(logical):
            raise PreparationError("accepted artifact actual/logical group mapping length differs")
        for actual_id, logical_id in zip(actual, logical, strict=True):
            actual_id = str(actual_id)
            logical_id = str(logical_id)
            if actual_id in actual_to_logical or logical_id in logical_to_actual:
                raise PreparationError("accepted artifact group mapping is not one-to-one")
            if logical_id not in planned:
                raise PreparationError(f"accepted artifact references unknown plan group: {logical_id}")
            actual_to_logical[actual_id] = logical_id
            logical_to_actual[logical_id] = actual_id
    accepted_actual = {str(value) for value in checkpoint.get("accepted_run_groups", [])}
    if accepted_actual and accepted_actual != set(actual_to_logical):
        raise PreparationError("checkpoint accepted group list disagrees with accepted artifacts")
    if set(planned) != set(logical_to_actual):
        raise PreparationError("accepted artifacts do not cover the complete logical plan")
    return actual_to_logical


def split_for_batch(batch_id: str) -> str:
    for split_name, batches in SPLIT_BATCHES.items():
        if batch_id in batches:
            return split_name
    raise PreparationError(f"batch is not assigned to a split: {batch_id}")


def _metadata_index(collection_root: Path) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for path in sorted(collection_root.glob("batches/*/metadata/*/run-metadata.json")):
        metadata = _json_read(path)
        run_id = str(metadata.get("run_id", ""))
        if not run_id or run_id in index:
            raise PreparationError(f"duplicate or missing run metadata identity: {path}")
        metadata["_metadata_path"] = str(path.relative_to(collection_root).as_posix())
        index[run_id] = metadata
    return index


def _scheduler_marker(metadata: Mapping[str, Any]) -> str:
    return "newer_scheduler_marker" if "scheduler" in metadata else "earlier_scheduler_marker"


def _run_metadata_by_group(
    collection_root: Path,
    provenance_rows: Sequence[Mapping[str, str]],
) -> dict[str, dict[str, Any]]:
    metadata_by_run = _metadata_index(collection_root)
    result: dict[str, dict[str, Any]] = {}
    for group_id in sorted({row["run_group_id"] for row in provenance_rows}):
        group_rows = [row for row in provenance_rows if row["run_group_id"] == group_id]
        run_ids = {row["run_id"] for row in group_rows}
        if len(run_ids) != 1:
            raise PreparationError(f"group has multiple run IDs: {group_id}")
        run_id = next(iter(run_ids))
        metadata = metadata_by_run.get(run_id)
        if metadata is None or str(metadata.get("run_group_id")) != group_id:
            raise PreparationError(f"accepted run metadata is missing or mismatched: {group_id}")
        result[group_id] = metadata
    return result


def _quantile(values: Sequence[float], probability: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise PreparationError("cannot compute a quantile of an empty sequence")
    position = (len(ordered) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def _stats(values: Sequence[float]) -> dict[str, Any]:
    if not values:
        raise PreparationError("cannot compute statistics for an empty sequence")
    return {
        "count": len(values),
        "unique_count": len(set(values)),
        "mean": statistics.fmean(values),
        "stddev_population": statistics.pstdev(values),
        "min": min(values),
        "q1": _quantile(values, 0.25),
        "median": _quantile(values, 0.5),
        "q3": _quantile(values, 0.75),
        "max": max(values),
        "zero_count": sum(value == 0 for value in values),
    }


def _numeric_matrix(rows: Sequence[Mapping[str, str]]) -> dict[str, list[float]]:
    return {
        feature: [_finite_float(row[feature], feature) for row in rows]
        for feature in FEATURE_COLUMNS
    }


def _pearson(left: Sequence[float], right: Sequence[float]) -> float | None:
    if len(left) != len(right) or not left:
        raise PreparationError("correlation inputs have incompatible lengths")
    left_mean = statistics.fmean(left)
    right_mean = statistics.fmean(right)
    left_delta = [value - left_mean for value in left]
    right_delta = [value - right_mean for value in right]
    denominator = math.sqrt(sum(value * value for value in left_delta) * sum(value * value for value in right_delta))
    if denominator == 0:
        return None
    return sum(a * b for a, b in zip(left_delta, right_delta, strict=True)) / denominator


def _histogram(values: Sequence[float], bins: int = 10) -> list[dict[str, Any]]:
    minimum = min(values)
    maximum = max(values)
    if minimum == maximum:
        return [{"bin": 0, "lower": minimum, "upper": maximum, "count": len(values)}]
    width = (maximum - minimum) / bins
    counts = [0] * bins
    for value in values:
        index = min(bins - 1, int((value - minimum) / width))
        counts[index] += 1
    return [
        {
            "bin": index,
            "lower": minimum + index * width,
            "upper": maximum if index == bins - 1 else minimum + (index + 1) * width,
            "count": counts[index],
        }
        for index in range(bins)
    ]


def run_training_eda(
    feature_rows: Sequence[Mapping[str, str]],
    labels: Sequence[Mapping[str, str]],
    provenance: Sequence[Mapping[str, str]],
    *,
    split_name: str,
) -> dict[str, Any]:
    """Compute EDA only when the caller explicitly supplies the train split."""

    if split_name != "train":
        raise PreparationError("training EDA is restricted to the train split")
    if not (len(feature_rows) == len(labels) == len(provenance)):
        raise PreparationError("training EDA inputs do not have corresponding rows")
    if any(str(row.get("split_name", "train")) != "train" for row in provenance):
        raise PreparationError("training EDA received a non-training provenance row")
    validate_feature_header(tuple(feature_rows[0]) if feature_rows else ())
    validate_feature_values(feature_rows)
    if any(row.get("ground_truth_label") not in CLASS_VALUES for row in labels):
        raise PreparationError("training EDA received an invalid label")

    values = _numeric_matrix(feature_rows)
    scopes: dict[str, list[int]] = {"all": list(range(len(labels)))}
    for label in sorted(CLASS_VALUES):
        scopes[label] = [index for index, row in enumerate(labels) if row["ground_truth_label"] == label]
    descriptive: dict[str, dict[str, dict[str, Any]]] = {}
    for scope, indices in scopes.items():
        descriptive[scope] = {
            feature: _stats([values[feature][index] for index in indices])
            for feature in FEATURE_COLUMNS
        }

    correlations = {
        left: {right: _pearson(values[left], values[right]) for right in FEATURE_COLUMNS}
        for left in FEATURE_COLUMNS
    }
    distributions = {
        scope: {
            feature: _histogram([values[feature][index] for index in indices])
            for feature in FEATURE_COLUMNS
        }
        for scope, indices in scopes.items()
    }

    vector_rows: dict[tuple[str, ...], list[int]] = defaultdict(list)
    for index, row in enumerate(feature_rows):
        vector_rows[tuple(row[feature] for feature in FEATURE_COLUMNS)].append(index)
    identical_vectors = []
    for vector, indices in sorted(vector_rows.items(), key=lambda item: (item[0], item[1])):
        if len(indices) < 2:
            continue
        label_counts = Counter(labels[index]["ground_truth_label"] for index in indices)
        groups = sorted({provenance[index]["run_group_id"] for index in indices})
        identical_vectors.append({
            "multiplicity": len(indices),
            "feature_values": list(vector),
            "row_indices": [labels[index]["dataset_row_index"] for index in indices],
            "label_counts": dict(sorted(label_counts.items())),
            "label_conflict": len(label_counts) > 1,
            "group_count": len(groups),
            "run_group_ids": groups,
        })

    scenario_indices: dict[str, list[int]] = defaultdict(list)
    for index, row in enumerate(provenance):
        scenario_indices[row["scenario_id"]].append(index)
    scenario_stats = {
        scenario: {
            "ground_truth_labels": sorted({labels[index]["ground_truth_label"] for index in indices}),
            "row_count": len(indices),
            "features": {
                feature: _stats([values[feature][index] for index in indices])
                for feature in FEATURE_COLUMNS
            },
        }
        for scenario, indices in sorted(scenario_indices.items())
    }

    normal_indices = scopes["normal"]
    anomalous_indices = scopes["anomalous"]
    class_range_separation = []
    for feature in FEATURE_COLUMNS:
        normal_values = [values[feature][index] for index in normal_indices]
        anomalous_values = [values[feature][index] for index in anomalous_indices]
        normal_max = max(normal_values)
        normal_min = min(normal_values)
        anomalous_max = max(anomalous_values)
        anomalous_min = min(anomalous_values)
        if normal_max < anomalous_min or anomalous_max < normal_min:
            class_range_separation.append({
                "feature": feature,
                "normal_range": [normal_min, normal_max],
                "anomalous_range": [anomalous_min, anomalous_max],
            })

    constant_features = [
        feature for feature in FEATURE_COLUMNS if len(set(values[feature])) == 1
    ]
    scenario_labels = {
        scenario: sorted({labels[index]["ground_truth_label"] for index in indices})
        for scenario, indices in sorted(scenario_indices.items())
    }
    return {
        "schema_version": EDA_SCHEMA_VERSION,
        "analysis_scope": "train",
        "held_out_splits_analyzed": [],
        "descriptive_statistics": descriptive,
        "feature_distributions": distributions,
        "pearson_correlations": correlations,
        "constant_features": constant_features,
        "identical_feature_vectors": identical_vectors,
        "class_range_separation": class_range_separation,
        "scenario_statistics": scenario_stats,
        "synthetic_data_shortcuts": {
            "constant_features": constant_features,
            "identical_vector_count": len(identical_vectors),
            "identical_vector_label_conflicts": sum(item["label_conflict"] for item in identical_vectors),
            "scenario_label_alignment": scenario_labels,
            "scenario_names_are_not_model_features": True,
            "interpretation": (
                "Non-overlapping class ranges and scenario-aligned labels can provide synthetic shortcuts; "
                "these observations are diagnostic only and no rows or features were removed."
            ),
        },
    }


def _source_artifact_record(path: Path, root: Path) -> dict[str, Any]:
    record: dict[str, Any] = {
        "path": path.relative_to(root).as_posix(),
        "sha256": sha256_file(path),
        "bytes": path.stat().st_size,
    }
    if path.suffix.lower() == ".csv":
        with path.open(newline="", encoding="utf-8") as handle:
            record["row_count"] = max(0, sum(1 for _ in handle) - 1)
    return record


def _portable_path(path: Path) -> str:
    """Prefer a repository-relative path so manifests are portable."""

    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _counter_dict(values: Iterable[str]) -> dict[str, int]:
    return dict(sorted(Counter(values).items()))


def _split_rows(
    dataset_rows: Sequence[Mapping[str, str]],
    provenance_rows: Sequence[Mapping[str, str]],
    labels: Sequence[Mapping[str, str]],
    actual_to_logical: Mapping[str, str],
    plan_groups: Mapping[str, Mapping[str, Any]],
    metadata_by_group: Mapping[str, Mapping[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    split_rows: dict[str, list[dict[str, Any]]] = {name: [] for name in SPLIT_ORDER}
    for dataset, provenance, label in zip(dataset_rows, provenance_rows, labels, strict=True):
        actual_group = provenance["run_group_id"]
        logical_group = actual_to_logical.get(actual_group)
        if logical_group is None:
            raise PreparationError(f"row references an unaccepted group: {actual_group}")
        plan_group = plan_groups[logical_group]
        split_name = split_for_batch(plan_group["batch_id"])
        if provenance["batch_id"] != plan_group["batch_id"]:
            raise PreparationError(f"provenance batch disagrees with logical plan group: {actual_group}")
        if provenance["scenario_id"] != plan_group["scenario_id"]:
            raise PreparationError(f"provenance scenario disagrees with logical plan group: {actual_group}")
        if label["ground_truth_label"] != plan_group["ground_truth_label"]:
            raise PreparationError(f"label disagrees with logical plan group: {actual_group}")
        metadata = metadata_by_group[actual_group]
        split_rows[split_name].append({
            "dataset": dataset,
            "provenance": provenance,
            "label": label,
            "actual_run_group_id": actual_group,
            "logical_plan_group_id": logical_group,
            "split_name": split_name,
            "scheduler_revision": _scheduler_marker(metadata),
        })
    return split_rows


def _split_summary(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    groups = sorted({row["actual_run_group_id"] for row in rows})
    logical_groups = sorted({row["logical_plan_group_id"] for row in rows})
    labels = [row["label"]["ground_truth_label"] for row in rows]
    scenarios = [row["provenance"]["scenario_id"] for row in rows]
    schedulers = [row["scheduler_revision"] for row in rows]
    scheduler_groups: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        scheduler_groups[row["scheduler_revision"]].add(row["actual_run_group_id"])
    return {
        "row_count": len(rows),
        "actual_group_count": len(groups),
        "logical_group_count": len(logical_groups),
        "actual_run_group_ids": groups,
        "logical_plan_group_ids": logical_groups,
        "class_counts": _counter_dict(labels),
        "scenario_counts": _counter_dict(scenarios),
        "scheduler_revision_counts": _counter_dict(schedulers),
        "scheduler_revision_group_counts": {
            marker: len(group_ids)
            for marker, group_ids in sorted(scheduler_groups.items())
        },
    }


def _write_eda(output_dir: Path, eda: Mapping[str, Any]) -> None:
    _json_write(output_dir / "eda" / "train" / "eda.json", eda)
    rows: list[dict[str, Any]] = []
    for scope, feature_stats in sorted(eda["descriptive_statistics"].items()):
        for feature in FEATURE_COLUMNS:
            rows.append({"scope": scope, "feature": feature, **feature_stats[feature]})
    _csv_write(output_dir / "eda" / "train" / "descriptive_statistics.csv", (
        "scope", "feature", "count", "unique_count", "mean", "stddev_population",
        "min", "q1", "median", "q3", "max", "zero_count",
    ), rows)

    correlation_rows = []
    for left in FEATURE_COLUMNS:
        correlation_rows.append({"feature": left, **eda["pearson_correlations"][left]})
    _csv_write(output_dir / "eda" / "train" / "correlations.csv", ("feature", *FEATURE_COLUMNS), correlation_rows)

    scenario_rows: list[dict[str, Any]] = []
    for scenario, scenario_data in sorted(eda["scenario_statistics"].items()):
        for feature in FEATURE_COLUMNS:
            scenario_rows.append({
                "scenario_id": scenario,
                "ground_truth_labels": ",".join(scenario_data["ground_truth_labels"]),
                "feature": feature,
                **scenario_data["features"][feature],
            })
    _csv_write(output_dir / "eda" / "train" / "scenario_feature_statistics.csv", (
        "scenario_id", "ground_truth_labels", "feature", "count", "unique_count", "mean",
        "stddev_population", "min", "q1", "median", "q3", "max", "zero_count",
    ), scenario_rows)


def prepare_dataset(
    source_dir: Path,
    output_dir: Path,
    *,
    collection_root: Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Prepare one immutable collection into deterministic split artifacts."""

    source_dir = source_dir.resolve()
    output_dir = output_dir.resolve()
    collection_root = (collection_root or source_dir.parent.parent).resolve()
    if source_dir == output_dir or output_dir.is_relative_to(source_dir):
        raise PreparationError("output directory must not be inside the original consolidated dataset")
    if output_dir.exists() and any(output_dir.iterdir()) and not force:
        raise PreparationError(f"refusing to overwrite non-empty output: {output_dir}")
    if output_dir.exists() and force:
        raise PreparationError("force overwrite is intentionally unsupported for read-only preparation safety")

    required_paths = {
        "dataset": source_dir / "dataset.csv",
        "features": source_dir / "features.csv",
        "labels": source_dir / "labels.csv",
        "provenance": source_dir / "provenance.csv",
        "validation": source_dir / "validation.json",
        "collection_statistics": source_dir / "collection-statistics.json",
        "checkpoint": collection_root / "checkpoint.json",
        "plan": collection_root / "plan.json",
    }
    missing = [str(path) for path in required_paths.values() if not path.is_file()]
    if missing:
        raise PreparationError(f"missing source artifacts: {missing}")

    dataset_rows = _csv_read(required_paths["dataset"], DATASET_HEADER)
    feature_rows = _csv_read(required_paths["features"], FEATURE_HEADER)
    label_rows = _csv_read(required_paths["labels"], LABEL_HEADER)
    provenance_rows = _csv_read(required_paths["provenance"], PROVENANCE_HEADER)
    validate_source_rows(dataset_rows, feature_rows, label_rows, provenance_rows)
    validation = _json_read(required_paths["validation"])
    if validation.get("issues") != [] or int(validation.get("valid_window_count", -1)) != len(dataset_rows):
        raise PreparationError("source validation.json does not accept the complete dataset")
    plan = _json_read(required_paths["plan"])
    checkpoint = _json_read(required_paths["checkpoint"])
    plan_groups = _plan_groups(plan)
    actual_to_logical = resolve_logical_groups(plan, checkpoint)
    metadata_by_group = _run_metadata_by_group(collection_root, provenance_rows)
    split_rows = _split_rows(
        dataset_rows, provenance_rows, label_rows, actual_to_logical, plan_groups, metadata_by_group
    )

    expected_split_sizes = {"train": 360, "validation": 120, "test": 120}
    expected_split_groups = {"train": 36, "validation": 12, "test": 12}
    for split_name in SPLIT_ORDER:
        rows = split_rows[split_name]
        summary = _split_summary(rows)
        if summary["row_count"] != expected_split_sizes[split_name]:
            raise PreparationError(f"{split_name} row count is not reproducible: {summary['row_count']}")
        if summary["actual_group_count"] != expected_split_groups[split_name]:
            raise PreparationError(f"{split_name} group count is not reproducible")
        if summary["actual_group_count"] != summary["logical_group_count"]:
            raise PreparationError(f"{split_name} has duplicate logical group mappings")
        if summary["class_counts"] != {"anomalous": expected_split_groups[split_name] * 5, "normal": expected_split_groups[split_name] * 5}:
            raise PreparationError(f"{split_name} class balance is invalid")
        if len(summary["scenario_counts"]) != 9:
            raise PreparationError(f"{split_name} does not cover all nine scenarios")
    all_groups = [group for split in SPLIT_ORDER for group in _split_summary(split_rows[split])["actual_run_group_ids"]]
    if len(all_groups) != len(set(all_groups)):
        raise PreparationError("split groups overlap")
    if sum(len(split_rows[split]) for split in SPLIT_ORDER) != len(dataset_rows):
        raise PreparationError("split rows do not cover the source dataset")

    output_dir.mkdir(parents=True, exist_ok=False)
    all_split_rows = [row for split in SPLIT_ORDER for row in split_rows[split]]
    all_scheduler_groups: dict[str, set[str]] = defaultdict(set)
    for row in all_split_rows:
        all_scheduler_groups[row["scheduler_revision"]].add(row["actual_run_group_id"])
    source_records = [
        _source_artifact_record(path, collection_root)
        for path in (required_paths[name] for name in ("dataset", "features", "labels", "provenance", "validation", "collection_statistics", "checkpoint", "plan"))
    ]
    source_records.sort(key=lambda record: record["path"])
    stats = _json_read(required_paths["collection_statistics"])
    manifest = {
        "schema_version": PREPARATION_SCHEMA_VERSION,
        "source": {
            "collection_root": _portable_path(collection_root),
            "consolidated_directory": _portable_path(source_dir),
            "dataset_schema_version": DATASET_SCHEMA_VERSION,
            "feature_schema": FEATURE_SCHEMA_ID,
            "source_commit": plan.get("source_commit"),
            "master_seed": plan.get("master_seed"),
            "target_valid_windows": plan.get("target_valid_windows"),
            "source_artifacts": source_records,
        },
        "collection_provenance": {
            "checkpoint_schema_version": checkpoint.get("checkpoint_schema_version"),
            "plan_schema_version": plan.get("plan_schema_version"),
            "accepted_artifact_count": len(checkpoint.get("accepted_artifacts", [])),
            "accepted_actual_group_count": len(actual_to_logical),
            "accepted_logical_group_count": len(set(actual_to_logical.values())),
            "replacement_actual_group_count": sum("replacement" in group for group in actual_to_logical),
            "valid_window_count": len(dataset_rows),
            "collection_statistics": stats,
            "accepted_run_metadata": [
                {
                    "run_id": str(metadata_by_group[actual_group].get("run_id")),
                    "actual_run_group_id": actual_group,
                    "logical_plan_group_id": actual_to_logical[actual_group],
                    "metadata_path": metadata_by_group[actual_group].get("_metadata_path"),
                    "scheduler_revision": _scheduler_marker(metadata_by_group[actual_group]),
                }
                for actual_group in sorted(metadata_by_group)
            ],
        },
        "reproducibility_limitations": {
            "mixed_scheduler_revision_group_counts": {
                marker: len(group_ids)
                for marker, group_ids in sorted(all_scheduler_groups.items())
            },
            "mixed_scheduler_revision_window_counts": _counter_dict(
                row["scheduler_revision"] for row in all_split_rows
            ),
            "comparability_note": (
                "Accepted runs contain an earlier and a newer scheduler marker. The feature schema is unchanged, "
                "but timing behavior may affect feature distributions and exact regeneration is not single-revision."
            ),
            "future_validation_only_sensitivity_analysis": {
                "recommended": True,
                "scope": "validation only",
                "method": (
                    "After a model is trained using train only, compare validation-only predictions and aggregate "
                    "metrics by scheduler marker and logical scenario, keeping all groups intact."
                ),
                "feasibility_note": (
                    "Validation has 12 groups and all nine scenarios, but several scenarios have only one group; "
                    "treat subgroup results as sensitivity evidence rather than definitive estimates."
                ),
            },
        },
        "feature_contract": {
            "columns": list(FEATURE_COLUMNS),
            "integer_columns": sorted(INTEGER_FEATURES),
            "model_predictor_policy": "features.csv only; no labels, IDs, scenarios, timestamps, or provenance",
        },
        "split_policy": {
            "assignment_unit": "logical_plan_group_id",
            "split_order": list(SPLIT_ORDER),
            "batch_assignment": {split: list(batches) for split, batches in SPLIT_BATCHES.items()},
            "group_disjoint": True,
            "chronological_batch_assignment": True,
        },
        "generated_artifacts": {
            "split_manifest": "split_manifest.json",
            "split_directories": {split: split for split in SPLIT_ORDER},
            "training_eda_directory": "eda/train",
        },
    }
    _json_write(output_dir / "manifest.json", manifest)

    summaries = {}
    for split_name in SPLIT_ORDER:
        rows = split_rows[split_name]
        feature_output = [{feature: row["dataset"][feature] for feature in FEATURE_COLUMNS} for row in rows]
        label_output = [
            {"dataset_row_index": row["label"]["dataset_row_index"], "ground_truth_label": row["label"]["ground_truth_label"]}
            for row in rows
        ]
        provenance_output = []
        for row in rows:
            original = row["provenance"]
            provenance_output.append({
                **original,
                "logical_plan_group_id": row["logical_plan_group_id"],
                "scheduler_revision": row["scheduler_revision"],
                "split_name": split_name,
            })
        split_dir = output_dir / split_name
        _csv_write(split_dir / "features.csv", FEATURE_HEADER, feature_output)
        _csv_write(split_dir / "labels.csv", LABEL_HEADER, label_output)
        _csv_write(split_dir / "provenance.csv", (*PROVENANCE_HEADER, "logical_plan_group_id", "scheduler_revision", "split_name"), provenance_output)
        summaries[split_name] = _split_summary(rows)

    split_manifest = {
        "schema_version": PREPARATION_SCHEMA_VERSION,
        "source_manifest": "manifest.json",
        "feature_schema": FEATURE_SCHEMA_ID,
        "feature_columns": list(FEATURE_COLUMNS),
        "split_assignment": {split: list(batches) for split, batches in SPLIT_BATCHES.items()},
        "splits": summaries,
        "leakage_checks": {
            "feature_headers_exact": True,
            "features_contain_metadata": False,
            "features_contain_labels": False,
            "row_correspondence_verified": True,
            "zero_actual_group_overlap": True,
            "zero_logical_group_overlap": True,
        },
        "held_out_protection": {
            "eda_scope": "train",
            "validation_feature_eda_performed": False,
            "test_feature_eda_performed": False,
            "model_training_performed": False,
            "feature_selection_performed": False,
            "threshold_selection_performed": False,
            "test_performance_evaluation_performed": False,
        },
    }
    _json_write(output_dir / "split_manifest.json", split_manifest)

    train_rows = split_rows["train"]
    eda = run_training_eda(
        [{feature: row["dataset"][feature] for feature in FEATURE_COLUMNS} for row in train_rows],
        [row["label"] for row in train_rows],
        [
            {
                **row["provenance"],
                "split_name": "train",
                "run_group_id": row["actual_run_group_id"],
            }
            for row in train_rows
        ],
        split_name="train",
    )
    _write_eda(output_dir, eda)
    return {
        "manifest": manifest,
        "split_manifest": split_manifest,
        "eda": eda,
        "output_dir": str(output_dir),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare the Phase 11.5 dataset with train-only EDA")
    parser.add_argument(
        "--source",
        type=Path,
        default=Path("experiments/dataset_collection/main-collection/consolidated/final"),
    )
    parser.add_argument(
        "--collection-root",
        type=Path,
        default=Path("experiments/dataset_collection/main-collection"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("experiments/dataset_collection/main-collection/prepared"),
    )
    args = parser.parse_args(argv)
    try:
        result = prepare_dataset(args.source, args.output, collection_root=args.collection_root)
    except PreparationError as exc:
        parser.error(str(exc))
    print(json.dumps({
        "output_dir": result["output_dir"],
        "split_counts": {split: result["split_manifest"]["splits"][split]["row_count"] for split in SPLIT_ORDER},
        "group_counts": {split: result["split_manifest"]["splits"][split]["actual_group_count"] for split in SPLIT_ORDER},
        "eda_scope": result["eda"]["analysis_scope"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
