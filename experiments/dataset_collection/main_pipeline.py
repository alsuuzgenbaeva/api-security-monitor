from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from .pipeline import DATASET_SCHEMA_VERSION, FEATURE_SCHEMA_ID


MAIN_PLAN_SCHEMA_VERSION = "main-behavioral-collection/1.0.0"
WINDOWS_PER_RUN = 10
RUN_GROUPS_PER_BATCH = 6
BATCH_COUNT = 10
TARGET_RUN_GROUPS = 60
TARGET_WINDOWS = 600
CHECKPOINT_WINDOWS = 360

NORMAL_SCENARIOS = (
    "normal",
    "legitimate_high_frequency",
    "benign_burst",
    "varied_endpoints_methods",
    "occasional_benign_errors",
)
ANOMALOUS_SCENARIOS = (
    "excessive_request_activity",
    "endpoint_diversity",
    "abnormal_error_rate",
    "combined_behavioral_anomalies",
)


def _label(scenario_id: str) -> str:
    return "normal" if scenario_id in NORMAL_SCENARIOS else "anomalous"


def build_collection_plan(
    *,
    master_seed: int,
    source_commit: str,
    smoke_test: bool = False,
) -> dict[str, Any]:
    if smoke_test:
        groups = 2
        windows_per_run = 1
        batch_count = 1
        batch_size = 2
        schedule = ("normal", "abnormal_error_rate")
    else:
        groups = TARGET_RUN_GROUPS
        windows_per_run = WINDOWS_PER_RUN
        batch_count = BATCH_COUNT
        batch_size = RUN_GROUPS_PER_BATCH
        schedule = None

    batches: list[dict[str, Any]] = []
    for batch_index in range(batch_count):
        runs: list[dict[str, Any]] = []
        for slot in range(batch_size):
            run_index = batch_index * batch_size + slot
            if schedule is not None:
                scenario_id = schedule[slot]
            elif slot < batch_size // 2:
                scenario_id = NORMAL_SCENARIOS[(batch_index * 3 + slot) % len(NORMAL_SCENARIOS)]
            else:
                anomaly_slot = slot - batch_size // 2
                scenario_id = ANOMALOUS_SCENARIOS[
                    (batch_index * 3 + anomaly_slot) % len(ANOMALOUS_SCENARIOS)
                ]
            runs.append({
                "run_index": run_index,
                "run_group_id": f"main-b{batch_index + 1:02d}-g{slot + 1:02d}",
                "scenario_id": scenario_id,
                "ground_truth_label": _label(scenario_id),
                "seed": master_seed + run_index,
            })
        batches.append({
            "batch_index": batch_index + 1,
            "batch_id": f"batch-{batch_index + 1:02d}",
            "run_groups": runs,
            "planned_windows": len(runs) * windows_per_run,
        })

    plan = {
        "plan_schema_version": MAIN_PLAN_SCHEMA_VERSION,
        "dataset_schema_version": DATASET_SCHEMA_VERSION,
        "feature_schema": FEATURE_SCHEMA_ID,
        "source_commit": source_commit,
        "master_seed": master_seed,
        "windows_per_run": windows_per_run,
        "run_groups_per_batch": batch_size,
        "batch_count": batch_count,
        "target_run_groups": groups,
        "target_valid_windows": groups * windows_per_run,
        "checkpoint_valid_windows": CHECKPOINT_WINDOWS if not smoke_test else 2,
        "batches": batches,
        "scenario_distribution": dict(Counter(
            run["scenario_id"] for batch in batches for run in batch["run_groups"]
        )),
        "class_distribution": dict(Counter(
            run["ground_truth_label"] for batch in batches for run in batch["run_groups"]
        )),
    }
    validate_collection_plan(plan)
    return plan


def validate_collection_plan(plan: dict[str, Any]) -> None:
    if plan.get("plan_schema_version") != MAIN_PLAN_SCHEMA_VERSION:
        raise ValueError("unsupported main collection plan schema")
    if plan.get("dataset_schema_version") != DATASET_SCHEMA_VERSION:
        raise ValueError("dataset schema does not match the main collection plan")
    if plan.get("feature_schema") != FEATURE_SCHEMA_ID:
        raise ValueError("feature schema does not match the main collection plan")
    batches = plan.get("batches")
    if not isinstance(batches, list) or not batches:
        raise ValueError("collection plan has no batches")
    groups: list[dict[str, Any]] = [
        run for batch in batches for run in batch.get("run_groups", [])
    ]
    if len({run.get("run_group_id") for run in groups}) != len(groups):
        raise ValueError("collection plan contains duplicate run groups")
    if len({run.get("seed") for run in groups}) != len(groups):
        raise ValueError("collection plan contains duplicate seeds")
    labels = Counter(run.get("ground_truth_label") for run in groups)
    if labels["normal"] != labels["anomalous"]:
        raise ValueError("collection plan is not class balanced")
    if int(plan.get("target_valid_windows", 0)) != len(groups) * int(plan["windows_per_run"]):
        raise ValueError("collection plan window target is inconsistent")


def write_json_atomic(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def new_checkpoint(plan: dict[str, Any]) -> dict[str, Any]:
    return {
        "checkpoint_schema_version": MAIN_PLAN_SCHEMA_VERSION,
        "plan_schema_version": plan["plan_schema_version"],
        "master_seed": plan["master_seed"],
        "target_valid_windows": plan["target_valid_windows"],
        "completed_batches": [],
        "failed_batches": [],
        "valid_window_count": 0,
        "accepted_run_groups": [],
        "accepted_plan_groups": [],
        "accepted_artifacts": [],
    }


def validate_checkpoint(checkpoint: dict[str, Any], plan: dict[str, Any]) -> None:
    if checkpoint.get("checkpoint_schema_version") != MAIN_PLAN_SCHEMA_VERSION:
        raise ValueError("unsupported checkpoint schema")
    if checkpoint.get("master_seed") != plan["master_seed"]:
        raise ValueError("checkpoint master seed does not match the plan")
    completed = checkpoint.get("completed_batches", [])
    failed = checkpoint.get("failed_batches", [])
    completed_ids = {
        item if isinstance(item, str) else item.get("batch_id") for item in completed
    }
    failed_ids = {
        item if isinstance(item, str) else item.get("batch_id") for item in failed
    }
    if completed_ids & failed_ids:
        raise ValueError("a batch cannot be both completed and failed")
    groups = checkpoint.get("accepted_run_groups", [])
    if len(groups) != len(set(groups)):
        raise ValueError("checkpoint contains duplicate accepted run groups")
    plan_groups = {
        run["run_group_id"] for batch in plan["batches"] for run in batch["run_groups"]
    }
    accepted_plan_groups = checkpoint.get("accepted_plan_groups")
    if accepted_plan_groups is None:
        accepted_plan_groups = [group for group in groups if group in plan_groups]
    if len(accepted_plan_groups) != len(set(accepted_plan_groups)):
        raise ValueError("checkpoint contains duplicate accepted plan run groups")
    if not set(accepted_plan_groups) <= plan_groups:
        raise ValueError("checkpoint contains an unknown accepted plan run group")

    artifacts = checkpoint.get("accepted_artifacts")
    if artifacts is None or (not artifacts and checkpoint.get("completed_batches")):
        artifacts = [
            {
                "batch_id": item["batch_id"],
                "output_directory": item.get("output_directory"),
                "valid_windows": item.get("valid_windows", 0),
                "run_groups": item.get("run_groups", []),
                "plan_run_groups": item.get("run_groups", []),
            }
            for item in checkpoint.get("completed_batches", [])
        ]
    artifact_groups: list[str] = []
    artifact_plan_groups: list[str] = []
    expected_windows = 0
    for artifact in artifacts:
        actual_groups = artifact.get("run_groups", [])
        logical_groups = artifact.get("plan_run_groups", actual_groups)
        if len(actual_groups) != len(logical_groups):
            raise ValueError("checkpoint artifact run-group mappings do not correspond")
        artifact_groups.extend(actual_groups)
        artifact_plan_groups.extend(logical_groups)
        expected_windows += int(artifact.get("valid_windows", 0))
    # Keep accepting the small pre-recovery test/legacy shape that recorded
    # only a completed batch and its accepted groups.  Real completed entries
    # include artifact paths and group identities; this fallback does not relax
    # duplicate checks for the new artifact form.
    if not artifact_groups and groups and checkpoint.get("completed_batches"):
        artifact_groups = list(groups)
        artifact_plan_groups = list(accepted_plan_groups)
        expected_windows = sum(
            int(item.get("valid_windows", 0)) for item in checkpoint["completed_batches"]
        )
    if len(artifact_groups) != len(set(artifact_groups)):
        raise ValueError("checkpoint artifacts contain duplicate accepted run groups")
    if len(artifact_plan_groups) != len(set(artifact_plan_groups)):
        raise ValueError("checkpoint artifacts contain duplicate accepted plan groups")
    if set(artifact_plan_groups) != set(accepted_plan_groups):
        raise ValueError("checkpoint accepted plan groups do not match its artifacts")
    if set(artifact_groups) != set(groups):
        raise ValueError("checkpoint accepted run groups do not match its artifacts")
    if int(checkpoint.get("valid_window_count", -1)) != expected_windows:
        raise ValueError("checkpoint valid window count is inconsistent")


def pending_batch_ids(plan: dict[str, Any], checkpoint: dict[str, Any]) -> tuple[str, ...]:
    accepted = set(checkpoint.get("accepted_plan_groups", []))
    if not accepted and checkpoint.get("accepted_run_groups"):
        plan_groups = {
            run["run_group_id"] for batch in plan["batches"] for run in batch["run_groups"]
        }
        accepted = {
            group for group in checkpoint.get("accepted_run_groups", []) if group in plan_groups
        }
    return tuple(
        batch["batch_id"] for batch in plan["batches"]
        if any(run["run_group_id"] not in accepted for run in batch["run_groups"])
    )


def checkpoint_artifacts(checkpoint: dict[str, Any]) -> list[dict[str, Any]]:
    """Return accepted artifact records, including pre-recovery checkpoints."""
    artifacts = checkpoint.get("accepted_artifacts")
    if artifacts is not None:
        return list(artifacts)
    return [
        {
            "batch_id": item["batch_id"],
            "attempt": item.get("attempt", 1),
            "output_directory": item["output_directory"],
            "valid_windows": int(item["valid_windows"]),
            "run_groups": list(item.get("run_groups", [])),
            "plan_run_groups": list(item.get("run_groups", [])),
        }
        for item in checkpoint.get("completed_batches", [])
    ]


def _read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValueError(f"{path} has no CSV header")
        return list(reader.fieldnames), list(reader)


def _require_batch_artifacts(batch_output: Path, expected_windows: int) -> tuple[list[str], list[dict[str, str]], list[dict[str, str]]]:
    validation_path = batch_output / "validation.json"
    dataset_path = batch_output / "dataset.csv"
    provenance_path = batch_output / "provenance.csv"
    for path in (validation_path, dataset_path, provenance_path):
        if not path.is_file():
            raise ValueError(f"missing batch artifact: {path}")
    validation = read_json(validation_path)
    if validation.get("issues") != []:
        raise ValueError("batch validation contains issues")
    if int(validation.get("valid_window_count", -1)) != expected_windows:
        raise ValueError("batch valid window count is not complete")
    if int(validation.get("valid_run_count", -1)) <= 0:
        raise ValueError("batch contains no valid runs")
    dataset_fields, dataset_rows = _read_csv(dataset_path)
    provenance_fields, provenance_rows = _read_csv(provenance_path)
    if len(dataset_rows) != expected_windows or len(provenance_rows) != expected_windows:
        raise ValueError("batch dataset/provenance rows do not match the expected windows")
    if dataset_fields[:3] != ["dataset_row_index", "dataset_schema_version", "ground_truth_label"]:
        raise ValueError("batch dataset header does not match the exporter contract")
    if len(dataset_fields[3:]) != 12:
        raise ValueError("batch dataset does not contain exactly 12 canonical features")
    if provenance_fields[:3] != ["dataset_row_index", "dataset_schema_version", "run_id"]:
        raise ValueError("batch provenance header does not match the exporter contract")
    if [int(row["dataset_row_index"]) for row in dataset_rows] != list(range(1, expected_windows + 1)):
        raise ValueError("batch dataset row identifiers are not contiguous")
    if [int(row["dataset_row_index"]) for row in provenance_rows] != list(range(1, expected_windows + 1)):
        raise ValueError("batch provenance row identifiers are not contiguous")
    return dataset_fields, dataset_rows, provenance_rows


def consolidate_batches(
    *,
    batch_artifacts: Iterable[tuple[str, Path, int]],
    destination: Path,
    expected_windows: int,
) -> dict[str, Any]:
    if destination.exists() and any(destination.iterdir()):
        raise FileExistsError(f"refusing to overwrite existing consolidation: {destination}")
    destination.mkdir(parents=True, exist_ok=True)

    all_dataset_rows: list[dict[str, str]] = []
    all_provenance_rows: list[dict[str, str]] = []
    feature_names: list[str] | None = None
    accepted_groups: set[str] = set()
    scenario_counts: Counter[str] = Counter()
    class_counts: Counter[str] = Counter()

    for batch_id, batch_output, batch_windows in batch_artifacts:
        fields, dataset_rows, provenance_rows = _require_batch_artifacts(batch_output, batch_windows)
        current_features = fields[3:]
        if feature_names is None:
            feature_names = current_features
        elif feature_names != current_features:
            raise ValueError("batch feature ordering differs")
        batch_groups: set[str] = set()
        for dataset_row, provenance_row in zip(dataset_rows, provenance_rows, strict=True):
            group_id = provenance_row.get("run_group_id", "")
            if not group_id or (group_id not in batch_groups and group_id in accepted_groups):
                raise ValueError("duplicate or missing run-group identity during consolidation")
            batch_groups.add(group_id)
            accepted_groups.add(group_id)
            global_index = len(all_dataset_rows) + 1
            combined_dataset = {
                "dataset_row_index": str(global_index),
                "dataset_schema_version": DATASET_SCHEMA_VERSION,
                "ground_truth_label": dataset_row["ground_truth_label"],
            }
            combined_dataset.update({name: dataset_row[name] for name in current_features})
            all_dataset_rows.append(combined_dataset)
            combined_provenance = {
                "dataset_row_index": str(global_index),
                "batch_id": batch_id,
                **{key: value for key, value in provenance_row.items() if key != "dataset_row_index"},
            }
            all_provenance_rows.append(combined_provenance)
            scenario_counts[provenance_row.get("scenario_id", "")] += 1
            class_counts[dataset_row.get("ground_truth_label", "")] += 1

    if len(all_dataset_rows) != expected_windows or len(all_provenance_rows) != expected_windows:
        raise ValueError("consolidated row count does not match the expected windows")
    if feature_names is None:
        raise ValueError("no batch artifacts were supplied")

    def write_csv(path: Path, fields: list[str], rows: list[dict[str, str]]) -> None:
        with path.open("x", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)

    dataset_fields = ["dataset_row_index", "dataset_schema_version", "ground_truth_label", *feature_names]
    write_csv(destination / "dataset.csv", dataset_fields, all_dataset_rows)
    write_csv(destination / "features.csv", feature_names,
              [{name: row[name] for name in feature_names} for row in all_dataset_rows])
    write_csv(destination / "labels.csv", ["dataset_row_index", "ground_truth_label"],
              [{key: row[key] for key in ("dataset_row_index", "ground_truth_label")}
               for row in all_dataset_rows])
    provenance_fields = list(all_provenance_rows[0])
    write_csv(destination / "provenance.csv", provenance_fields, all_provenance_rows)

    validation = {
        "dataset_schema_version": DATASET_SCHEMA_VERSION,
        "feature_schema": FEATURE_SCHEMA_ID,
        "valid_window_count": len(all_dataset_rows),
        "run_group_count": len(accepted_groups),
        "dataset_provenance_row_correspondence": True,
        "issues": [],
        "model_feature_matrix": "features.csv",
        "model_feature_columns": feature_names,
        "labels_file": "labels.csv",
        "provenance_file": "provenance.csv",
    }
    write_json_atomic(destination / "validation.json", validation)
    statistics = {
        "valid_window_count": len(all_dataset_rows),
        "run_group_count": len(accepted_groups),
        "scenario_window_counts": dict(sorted(scenario_counts.items())),
        "class_window_counts": dict(sorted(class_counts.items())),
        "scenario_run_group_counts": dict(sorted({
            scenario: len({
                row.get("run_group_id", "") for row in all_provenance_rows
                if row.get("scenario_id", "") == scenario
            })
            for scenario in scenario_counts
        }.items())),
    }
    write_json_atomic(destination / "collection-statistics.json", statistics)
    return statistics
