from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPOSITORY = Path(__file__).resolve().parents[2]
if str(REPOSITORY) not in sys.path:
    sys.path.insert(0, str(REPOSITORY))
TRAFFIC_GENERATOR = REPOSITORY / "experiments/traffic-generator"
if str(TRAFFIC_GENERATOR) not in sys.path:
    sys.path.insert(0, str(TRAFFIC_GENERATOR))

from experiments.dataset_collection.main_pipeline import (
    CHECKPOINT_WINDOWS,
    MAIN_PLAN_SCHEMA_VERSION,
    build_collection_plan,
    checkpoint_artifacts,
    consolidate_batches,
    new_checkpoint,
    read_json,
    validate_checkpoint,
    validate_collection_plan,
    write_json_atomic,
)
from traffic_generator.runner import TrafficRunner
from traffic_generator.scenarios import build_scenario


DEFAULT_MAX_BATCH_ATTEMPTS = 3


def _repository_root() -> Path:
    return REPOSITORY


def _source_commit(root: Path) -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=root, check=True,
            capture_output=True, text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def _relative_to_repository(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError as exc:
        raise ValueError("main collection root must be inside the repository") from exc


def _batch_output_paths(root: Path, batch_id: str, attempt: int) -> tuple[Path, Path]:
    attempt_id = f"{batch_id}-attempt-{attempt:02d}"
    directory = root / "batches" / attempt_id
    return directory / "metadata", directory / "output"


def _build_pilot_command(
    *,
    repository: Path,
    metadata_path: Path,
    output_path: Path,
    target: str,
    port: int,
    duration_seconds: int,
    seed: int,
    scenario_ids: list[str],
    group_ids: list[str],
    run_seeds: list[int] | None = None,
) -> list[str]:
    """Build one Windows-safe run_pilot invocation."""
    command = [
        "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
        str(repository / "experiments/dataset_collection/run_pilot.ps1"),
        "-Target", target, "-Port", str(port),
        "-Metadata", _relative_to_repository(metadata_path, repository),
        "-Output", _relative_to_repository(output_path, repository),
        "-DurationSeconds", str(duration_seconds), "-Seed", str(seed),
    ]
    # Windows PowerShell rejects repeated occurrences of an array parameter.
    # The script splits these single values back into arrays. Keeping argv as a
    # list preserves paths containing spaces and non-ASCII characters.
    if scenario_ids:
        command.extend(["-ScenarioIds", ",".join(scenario_ids)])
    if group_ids:
        command.extend(["-RunGroupIds", ",".join(group_ids)])
    if run_seeds:
        command.extend(["-RunSeeds", ",".join(str(seed) for seed in run_seeds)])
    return command


def _run_batch(
    *,
    repository: Path,
    root: Path,
    batch: dict[str, Any],
    attempt: int,
    base_port: int,
    duration_seconds: int,
    replacement: bool,
    runs: list[dict[str, Any]] | None = None,
    expected_windows: int | None = None,
) -> tuple[bool, Path, Path, str | None]:
    batch_id = str(batch["batch_id"])
    metadata_path, output_path = _batch_output_paths(root, batch_id, attempt)
    if output_path.is_dir():
        try:
            validation = read_json(output_path / "validation.json")
            if (validation.get("issues") == []
                    and int(validation.get("valid_window_count", -1))
                    == int(expected_windows if expected_windows is not None else batch["planned_windows"])):
                return True, metadata_path, output_path, None
        except (OSError, ValueError, KeyError):
            pass
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.mkdir(exist_ok=False)
    output_path.mkdir(exist_ok=False)
    runs = runs or list(batch["run_groups"])
    seed_offset = attempt * 1_000_000
    scenario_ids = [str(run["scenario_id"]) for run in runs]
    group_ids = [
        f"{run['run_group_id']}-replacement-{attempt:02d}" if replacement else str(run["run_group_id"])
        for run in runs
    ]
    seeds = [int(run["seed"]) + seed_offset for run in runs]
    command = _build_pilot_command(
        repository=repository,
        metadata_path=metadata_path,
        output_path=output_path,
        target=f"http://127.0.0.1:{base_port}",
        port=base_port,
        duration_seconds=duration_seconds,
        seed=seeds[0],
        scenario_ids=scenario_ids,
        group_ids=group_ids,
        run_seeds=seeds,
    )
    result = subprocess.run(command, cwd=repository, capture_output=True, text=True)
    (metadata_path.parent / "batch-command.json").write_text(
        json.dumps({"command": command, "scenario_ids": scenario_ids, "seeds": seeds}, indent=2) + "\n",
        encoding="utf-8",
    )
    (metadata_path / "workflow.stdout.log").write_text(result.stdout or "", encoding="utf-8")
    (metadata_path / "workflow.stderr.log").write_text(result.stderr or "", encoding="utf-8")
    if result.returncode != 0:
        return False, metadata_path, output_path, f"run_pilot exited with code {result.returncode}"
    try:
        validation = read_json(output_path / "validation.json")
        expected = int(expected_windows if expected_windows is not None else batch["planned_windows"])
        if validation.get("issues") != [] or int(validation.get("valid_window_count", -1)) != expected:
            return False, metadata_path, output_path, "batch validation did not accept every planned window"
    except (OSError, ValueError, KeyError) as exc:
        return False, metadata_path, output_path, f"batch artifacts are incomplete: {type(exc).__name__}"
    return True, metadata_path, output_path, None


def _accepted_artifacts(root: Path, checkpoint: dict[str, Any]) -> list[tuple[str, Path, int]]:
    artifacts: list[tuple[str, Path, int]] = []
    for completed in checkpoint_artifacts(checkpoint):
        artifacts.append((
            completed["batch_id"],
            Path(completed["output_directory"]),
            int(completed["valid_windows"]),
        ))
    return artifacts


def _preflight_pending(*, root: Path, plan: dict[str, Any], checkpoint: dict[str, Any]) -> int:
    """Check every pending plan run and the latest failed replacement seeds.

    This only builds and projects schedules; it does not contact the target,
    create a database, or write collection artifacts.
    """
    accepted = set(checkpoint.get("accepted_plan_groups", []))
    records: list[dict[str, Any]] = []
    for batch in plan["batches"]:
        for run in batch["run_groups"]:
            if run["run_group_id"] not in accepted:
                records.append({
                    "source": "plan",
                    "batch_id": batch["batch_id"],
                    "run_group_id": run["run_group_id"],
                    "scenario_id": run["scenario_id"],
                    "seed": int(run["seed"]),
                })

    # Include replacement seeds from the most recent failed attempt for each
    # pending batch.  They are diagnostic preflight inputs only; they never
    # replace the immutable plan or alter the next collection seed.
    latest_failures: dict[str, dict[str, Any]] = {}
    for failure in checkpoint.get("failed_batches", []):
        batch_id = str(failure.get("batch_id"))
        if (batch_id not in latest_failures
                or int(failure.get("attempt", 0)) > int(latest_failures[batch_id].get("attempt", 0))):
            latest_failures[batch_id] = failure
    for failure in latest_failures.values():
        batch_id = str(failure.get("batch_id"))
        command_path = Path(failure.get("metadata_directory", "")).parent / "batch-command.json"
        if not command_path.is_file():
            continue
        command = read_json(command_path)
        for group_id, scenario_id, seed in zip(
                command.get("command", [])[command.get("command", []).index("-RunGroupIds") + 1].split(",")
                if "-RunGroupIds" in command.get("command", []) else [],
                command.get("scenario_ids", []), command.get("seeds", []), strict=False):
            if str(group_id) in checkpoint.get("accepted_run_groups", []):
                continue
            records.append({
                "source": "failed_attempt",
                "batch_id": batch_id,
                "run_group_id": str(group_id),
                "scenario_id": str(scenario_id),
                "seed": int(seed),
            })

    seen: set[tuple[str, int]] = set()
    results: list[dict[str, Any]] = []
    for record in records:
        key = (record["run_group_id"], record["seed"])
        if key in seen:
            continue
        seen.add(key)
        result = dict(record)
        try:
            scenario = build_scenario(
                record["scenario_id"], seed=record["seed"], duration_seconds=600.0
            )
            scheduled, scheduler = TrafficRunner._prepare_schedule(
                scenario.requests, 600.0, 20.0, aligned=True
            )
            result.update({
                "status": "feasible",
                "request_count": len(scheduled),
                "projected_window_count": scheduler["projected_window_count"],
                "adjusted_request_count": scheduler["adjusted_request_count"],
                "rate_limit_mode": scheduler["rate_limit_mode"],
                "max_planned_offset_seconds": max(
                    request.scheduled_offset_seconds for request in scheduled
                ),
            })
        except Exception as exc:
            result.update({
                "status": "infeasible",
                "error_type": type(exc).__name__,
                "error": str(exc),
            })
        results.append(result)
    print(json.dumps({
        "schema_version": "main-collection-scheduler-preflight/1.0.0",
        "collection_target_windows": plan["target_valid_windows"],
        "accepted_windows": checkpoint["valid_window_count"],
        "pending_record_count": len(results),
        "results": results,
    }, indent=2, sort_keys=True))
    return 0 if all(item["status"] == "feasible" for item in results) else 2


def _verify_completed_artifact(
    output_directory: Path, *, expected_groups: list[str], expected_windows: int,
    windows_per_run: int,
) -> None:
    validation = read_json(output_directory / "validation.json")
    if validation.get("issues") != [] or int(validation.get("valid_window_count", -1)) != expected_windows:
        raise ValueError("completed artifact is not fully validated")
    _, provenance = _read_csv(output_directory / "provenance.csv")
    groups = [row.get("run_group_id", "") for row in provenance]
    if set(groups) != set(expected_groups) or len(groups) != expected_windows:
        raise ValueError("completed artifact run groups do not match the scheduled selection")
    if any(groups.count(group) != windows_per_run for group in expected_groups):
        raise ValueError("completed artifact does not contain complete run groups")


def _same_artifact(left: dict[str, Any], right: dict[str, Any]) -> bool:
    fields = ("batch_id", "output_directory", "valid_windows", "run_groups", "plan_run_groups")
    return all(left.get(field) == right.get(field) for field in fields)


def _read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValueError(f"{path} has no CSV header")
        return list(reader.fieldnames), list(reader)


def _recoverable_groups(
    *, batch: dict[str, Any], metadata_directory: Path, output_directory: Path,
    windows_per_run: int,
) -> tuple[list[str], list[str], list[dict[str, str]], list[dict[str, str]], dict[str, Any]]:
    """Verify exporter-accepted complete groups without changing feature values."""
    validation = read_json(output_directory / "validation.json")
    if validation.get("dataset_provenance_row_correspondence") is not True:
        raise ValueError("failed batch does not confirm dataset/provenance correspondence")
    if not validation.get("issues"):
        raise ValueError("failed batch has no recorded validation failure")

    dataset_fields, dataset_rows = _read_csv(output_directory / "dataset.csv")
    provenance_fields, provenance_rows = _read_csv(output_directory / "provenance.csv")
    if len(dataset_rows) != len(provenance_rows):
        raise ValueError("failed batch dataset/provenance row counts differ")
    if int(validation.get("valid_window_count", -1)) != len(dataset_rows):
        raise ValueError("failed batch validation count does not match its rows")
    if int(validation.get("valid_run_count", -1)) < 1:
        raise ValueError("failed batch has no exporter-accepted runs")
    if [int(row["dataset_row_index"]) for row in dataset_rows] != list(range(1, len(dataset_rows) + 1)):
        raise ValueError("failed batch dataset row identifiers are not contiguous")
    if [int(row["dataset_row_index"]) for row in provenance_rows] != list(range(1, len(provenance_rows) + 1)):
        raise ValueError("failed batch provenance row identifiers are not contiguous")

    planned = {run["run_group_id"]: run for run in batch["run_groups"]}
    by_group: dict[str, list[tuple[dict[str, str], dict[str, str]]]] = {}
    for dataset_row, provenance_row in zip(dataset_rows, provenance_rows, strict=True):
        group_id = provenance_row.get("run_group_id", "")
        if group_id not in planned:
            raise ValueError(f"failed batch contains an unknown run group: {group_id}")
        if provenance_row.get("validation_status") != "valid":
            raise ValueError(f"recovery row for {group_id} is not marked valid")
        by_group.setdefault(group_id, []).append((dataset_row, provenance_row))

    metadata_by_group: dict[str, dict[str, Any]] = {}
    metadata_run_ids: set[str] = set()
    metadata_files = sorted(metadata_directory.glob("*/run-metadata.json"))
    for metadata_file in metadata_files:
        metadata = read_json(metadata_file)
        run_id = str(metadata.get("run_id", ""))
        group_id = str(metadata.get("run_group_id", ""))
        if not run_id or group_id in metadata_by_group or run_id in metadata_run_ids:
            raise ValueError("failed batch metadata contains duplicate or missing identity")
        metadata_by_group[group_id] = metadata
        metadata_run_ids.add(run_id)

    valid_groups: list[str] = []
    selected_dataset: list[dict[str, str]] = []
    selected_provenance: list[dict[str, str]] = []
    for group_id, rows in by_group.items():
        if len(rows) != windows_per_run:
            raise ValueError(f"run group {group_id} does not contain complete windows")
        run = planned[group_id]
        metadata = metadata_by_group.get(group_id)
        if metadata is None:
            raise ValueError(f"run group {group_id} has no metadata")
        run_id = str(metadata.get("run_id", ""))
        if any(provenance.get("run_id") != run_id for _, provenance in rows):
            raise ValueError(f"run group {group_id} has inconsistent run identity")
        if metadata.get("scenario_id") != run["scenario_id"]:
            raise ValueError(f"run group {group_id} scenario differs from the plan")
        if metadata.get("ground_truth_label") != run["ground_truth_label"]:
            raise ValueError(f"run group {group_id} label differs from the plan")
        if metadata.get("completion_status") != "completed":
            raise ValueError(f"run group {group_id} is not complete")
        if int(metadata.get("actual_request_count", -1)) != int(metadata.get("planned_request_count", -2)):
            raise ValueError(f"run group {group_id} has incomplete request counts")
        indexes = sorted(int(provenance["window_index"]) for _, provenance in rows)
        if indexes != list(range(windows_per_run)):
            raise ValueError(f"run group {group_id} does not contain every window index")
        if any(dataset.get("ground_truth_label") != run["ground_truth_label"]
               or provenance.get("scenario_id") != run["scenario_id"]
               for dataset, provenance in rows):
            raise ValueError(f"run group {group_id} has inconsistent provenance labels")
        valid_groups.append(group_id)
        for dataset, provenance in rows:
            selected_dataset.append(dataset)
            selected_provenance.append(provenance)

    if len(valid_groups) != int(validation["valid_run_count"]):
        raise ValueError("failed batch valid run count does not match complete groups")
    invalid_run_ids = {
        str(metadata.get("run_id")) for group_id, metadata in metadata_by_group.items()
        if group_id not in valid_groups
    }
    issues_text = "\n".join(str(issue) for issue in validation["issues"])
    if any(run_id not in issues_text for run_id in invalid_run_ids):
        raise ValueError("failed batch issues do not account for every rejected run")
    if len(selected_dataset) != int(validation["valid_window_count"]):
        raise ValueError("complete recovered groups do not account for validated rows")
    return dataset_fields, provenance_fields, selected_dataset, selected_provenance, validation


def _recover_failed_batch(
    *, root: Path, batch: dict[str, Any], failure: dict[str, Any],
    checkpoint: dict[str, Any], windows_per_run: int,
) -> dict[str, Any] | None:
    metadata_directory = Path(failure["metadata_directory"])
    output_directory = Path(failure["output_directory"])
    recovery_directory = output_directory.parent / "recovered-valid-groups"
    manifest_path = recovery_directory / "recovery.json"
    if manifest_path.is_file():
        manifest = read_json(manifest_path)
        artifact = manifest["artifact"]
        _verify_completed_artifact(
            Path(artifact["output_directory"]),
            expected_groups=list(artifact["run_groups"]),
            expected_windows=int(artifact["valid_windows"]),
            windows_per_run=windows_per_run,
        )
        if any(_same_artifact(artifact, accepted)
               for accepted in checkpoint.get("accepted_artifacts", [])):
            # The manifest and its validated artifact are already represented
            # in the checkpoint. Re-running recovery is an intentional no-op.
            return None
        if set(artifact.get("plan_run_groups", [])) & set(checkpoint.get("accepted_plan_groups", [])):
            raise ValueError("recovery would duplicate an already accepted plan run group")
        return artifact
    if not (metadata_directory.is_dir() and output_directory.is_dir()):
        return None
    try:
        dataset_fields, provenance_fields, dataset_rows, provenance_rows, source_validation = (
            _recoverable_groups(
                batch=batch,
                metadata_directory=metadata_directory,
                output_directory=output_directory,
                windows_per_run=windows_per_run,
            )
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError):
        return None

    accepted_plan_groups = set(checkpoint.get("accepted_plan_groups", []))
    if accepted_plan_groups.intersection(
            row["run_group_id"] for row in provenance_rows):
        raise ValueError("recovery would duplicate an already accepted plan run group")
    recovery_directory.mkdir(parents=True, exist_ok=False)
    recovered_output = recovery_directory / "output"
    recovered_output.mkdir()

    def write_csv(path: Path, fields: list[str], rows: list[dict[str, str]]) -> None:
        with path.open("x", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)

    recovered_dataset = []
    recovered_provenance = []
    for index, (dataset, provenance) in enumerate(zip(dataset_rows, provenance_rows, strict=True), start=1):
        recovered_dataset.append({**dataset, "dataset_row_index": str(index)})
        recovered_provenance.append({**provenance, "dataset_row_index": str(index)})
    write_csv(recovered_output / "dataset.csv", dataset_fields, recovered_dataset)
    write_csv(recovered_output / "provenance.csv", provenance_fields, recovered_provenance)
    write_json_atomic(recovered_output / "validation.json", {
        "dataset_schema_version": source_validation.get("dataset_schema_version"),
        "feature_schema": source_validation.get("feature_schema"),
        "metadata_run_count": source_validation.get("metadata_run_count"),
        "valid_run_count": source_validation["valid_run_count"],
        "valid_window_count": source_validation["valid_window_count"],
        "dataset_provenance_row_correspondence": True,
        "predictor_row_count": source_validation["valid_window_count"],
        "issues": [],
        "recovered_from_failed_batch": True,
    })
    groups = sorted({row["run_group_id"] for row in recovered_provenance})
    artifact = {
        "batch_id": batch["batch_id"],
        "attempt": failure.get("attempt", 1),
        "recovery": True,
        "output_directory": str(recovered_output),
        "valid_windows": len(recovered_dataset),
        "run_groups": groups,
        "plan_run_groups": groups,
    }
    write_json_atomic(manifest_path, {
        "recovery_schema_version": "main-collection-recovery/1.0.0",
        "source_metadata_directory": str(metadata_directory),
        "source_output_directory": str(output_directory),
        "source_validation": source_validation,
        "recovered_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "artifact": artifact,
    })
    return artifact


def _recover_failed_batches(*, root: Path, plan: dict[str, Any], checkpoint: dict[str, Any]) -> bool:
    changed = False
    windows_per_run = int(plan["windows_per_run"])
    for batch in plan["batches"]:
        for failure in [item for item in checkpoint["failed_batches"] if item["batch_id"] == batch["batch_id"]]:
            artifact = _recover_failed_batch(
                root=root, batch=batch, failure=failure, checkpoint=checkpoint,
                windows_per_run=windows_per_run,
            )
            if artifact is None:
                continue
            known_artifacts = checkpoint.setdefault("accepted_artifacts", [])
            if any(item.get("output_directory") == artifact["output_directory"] for item in known_artifacts):
                continue
            known_artifacts.append(artifact)
            checkpoint.setdefault("accepted_run_groups", []).extend(artifact["run_groups"])
            checkpoint.setdefault("accepted_plan_groups", []).extend(artifact["plan_run_groups"])
            checkpoint["valid_window_count"] += int(artifact["valid_windows"])
            changed = True
    return changed


def execute(args: argparse.Namespace) -> int:
    repository = _repository_root()
    root = (repository / args.root).resolve()
    plan_path = root / "plan.json"
    checkpoint_path = root / "checkpoint.json"
    root.mkdir(parents=True, exist_ok=True)

    if plan_path.exists():
        if not args.resume:
            raise FileExistsError("existing collection plan found; use --resume to continue it")
        plan = read_json(plan_path)
        validate_collection_plan(plan)
        if int(plan["master_seed"]) != args.master_seed:
            raise ValueError("existing plan uses a different master seed")
    else:
        if any(root.iterdir()):
            raise FileExistsError("collection root is non-empty but has no plan.json")
        plan = build_collection_plan(
            master_seed=args.master_seed,
            source_commit=_source_commit(repository),
            smoke_test=args.smoke_test,
        )
        write_json_atomic(plan_path, plan)

    if checkpoint_path.exists():
        checkpoint = read_json(checkpoint_path)
        validate_checkpoint(checkpoint, plan)
        if args.preflight_only:
            return _preflight_pending(root=root, plan=plan, checkpoint=checkpoint)
        if _recover_failed_batches(root=root, plan=plan, checkpoint=checkpoint):
            write_json_atomic(checkpoint_path, checkpoint)
            validate_checkpoint(checkpoint, plan)
        if args.recover_only:
            print(f"recovery complete: windows={checkpoint['valid_window_count']}")
            return 0
    else:
        checkpoint = new_checkpoint(plan)
        write_json_atomic(checkpoint_path, checkpoint)

    if checkpoint["valid_window_count"] >= plan["target_valid_windows"]:
        final = root / "consolidated" / "final"
        if not final.exists():
            consolidate_batches(
                batch_artifacts=_accepted_artifacts(root, checkpoint),
                destination=final,
                expected_windows=int(plan["target_valid_windows"]),
            )
        print(f"collection already complete: windows={checkpoint['valid_window_count']}")
        return 0

    accepted_plan_groups = set(checkpoint.get("accepted_plan_groups", []))
    processed = 0
    for batch in plan["batches"]:
        batch_id = batch["batch_id"]
        missing_runs = [
            run for run in batch["run_groups"]
            if run["run_group_id"] not in accepted_plan_groups
        ]
        if not missing_runs:
            continue
        if processed >= args.max_batches:
            break
        previous_failures = [item for item in checkpoint["failed_batches"] if item["batch_id"] == batch_id]
        if previous_failures and not args.retry_failed:
            print(f"batch {batch_id} is failed; resume with --retry-failed", file=sys.stderr)
            return 2
        attempt = max((int(item.get("attempt", 0)) for item in previous_failures), default=0) + 1
        if attempt > args.max_attempts_per_batch:
            print(
                f"batch {batch_id} exceeded the bounded retry limit "
                f"({args.max_attempts_per_batch} attempts); preserving pending groups",
                file=sys.stderr,
            )
            return 2
        candidate_output = root / "batches" / f"{batch_id}-attempt-{attempt:02d}" / "output"
        existing_complete = False
        if candidate_output.is_dir():
            try:
                existing_validation = read_json(candidate_output / "validation.json")
                existing_complete = (
                    existing_validation.get("issues") == []
                    and int(existing_validation.get("valid_window_count", -1))
                    == int(batch["planned_windows"])
                )
            except (OSError, ValueError, KeyError):
                existing_complete = False
        while candidate_output.parent.exists() and not existing_complete:
            attempt += 1
            candidate_output = root / "batches" / f"{batch_id}-attempt-{attempt:02d}" / "output"
        if attempt > args.max_attempts_per_batch:
            print(
                f"batch {batch_id} exceeded the bounded retry limit "
                f"({args.max_attempts_per_batch} attempts); preserving pending groups",
                file=sys.stderr,
            )
            return 2
        replacement = attempt > 1 or len(missing_runs) != len(batch["run_groups"])
        expected_windows = len(missing_runs) * int(plan["windows_per_run"])
        planned_groups = [
            f"{run['run_group_id']}-replacement-{attempt:02d}" if replacement else run["run_group_id"]
            for run in missing_runs
        ]
        success, metadata_path, output_path, error = _run_batch(
            repository=repository,
            root=root,
            batch=batch,
            attempt=attempt,
            base_port=args.base_port + int(batch["batch_index"]),
            duration_seconds=int(plan["windows_per_run"]) * 60,
            replacement=replacement,
            runs=missing_runs,
            expected_windows=expected_windows,
        )
        if success:
            try:
                _verify_completed_artifact(
                    output_path,
                    expected_groups=planned_groups,
                    expected_windows=expected_windows,
                    windows_per_run=int(plan["windows_per_run"]),
                )
            except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
                success = False
                error = f"completed artifact identity verification failed: {exc}"
        processed += 1
        if not success:
            checkpoint["failed_batches"].append({
                "batch_id": batch_id,
                "attempt": attempt,
                "error": error,
                "metadata_directory": str(metadata_path),
                "output_directory": str(output_path),
            })
            write_json_atomic(checkpoint_path, checkpoint)
            print(f"batch {batch_id} failed; artifacts preserved at {metadata_path}", file=sys.stderr)
            return 2

        if set(planned_groups) & set(checkpoint["accepted_run_groups"]):
            raise ValueError("batch would duplicate an accepted run group")
        artifact = {
            "batch_id": batch_id,
            "attempt": attempt,
            "replacement": replacement,
            "metadata_directory": str(metadata_path),
            "output_directory": str(output_path),
            "valid_windows": expected_windows,
            "run_groups": planned_groups,
            "plan_run_groups": [run["run_group_id"] for run in missing_runs],
        }
        if set(artifact["plan_run_groups"]) & set(checkpoint.get("accepted_plan_groups", [])):
            raise ValueError("batch would duplicate an accepted plan run group")
        checkpoint.setdefault("accepted_artifacts", []).append(artifact)
        checkpoint["failed_batches"] = [
            item for item in checkpoint["failed_batches"] if item["batch_id"] != batch_id
        ]
        checkpoint["accepted_run_groups"].extend(planned_groups)
        checkpoint.setdefault("accepted_plan_groups", []).extend(artifact["plan_run_groups"])
        checkpoint["valid_window_count"] = sum(
            int(item["valid_windows"]) for item in checkpoint["accepted_artifacts"]
        )
        accepted_plan_groups.update(artifact["plan_run_groups"])
        if not any(item["batch_id"] == batch_id for item in checkpoint["completed_batches"]):
            batch_plan_groups = {run["run_group_id"] for run in batch["run_groups"]}
            if batch_plan_groups <= accepted_plan_groups:
                checkpoint["completed_batches"].append({
                    "batch_id": batch_id,
                    "attempt": attempt,
                    "replacement": replacement,
                    "metadata_directory": str(metadata_path),
                    "output_directory": str(output_path),
                    "valid_windows": int(batch["planned_windows"]),
                    "run_groups": [
                        item["run_group_id"] for item in batch["run_groups"]
                    ],
                })
        write_json_atomic(checkpoint_path, checkpoint)
        validate_checkpoint(checkpoint, plan)

        if (not args.smoke_test
                and checkpoint["valid_window_count"] == plan["checkpoint_valid_windows"]):
            consolidate_batches(
                batch_artifacts=_accepted_artifacts(root, checkpoint),
                destination=root / "consolidated" / f"checkpoint-{CHECKPOINT_WINDOWS}",
                expected_windows=CHECKPOINT_WINDOWS,
            )
        if checkpoint["valid_window_count"] == plan["target_valid_windows"]:
            consolidate_batches(
                batch_artifacts=_accepted_artifacts(root, checkpoint),
                destination=root / "consolidated" / "final",
                expected_windows=int(plan["target_valid_windows"]),
            )
            print(f"collection complete: windows={checkpoint['valid_window_count']}")
            return 0
        print(f"completed {batch_id}: windows={checkpoint['valid_window_count']}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Resumable Phase 11.5 main behavioral dataset collection")
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--master-seed", type=int, default=20261229)
    parser.add_argument("--base-port", type=int, default=18100)
    parser.add_argument("--smoke-test", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--retry-failed", action="store_true")
    parser.add_argument("--recover-only", action="store_true",
                        help="Verify and recover accepted groups without scheduling runs")
    parser.add_argument("--preflight-only", action="store_true",
                        help="Project all pending schedules without contacting the target")
    parser.add_argument("--max-batches", type=int, default=10)
    parser.add_argument("--max-attempts-per-batch", type=int, default=DEFAULT_MAX_BATCH_ATTEMPTS)
    args = parser.parse_args()
    if args.max_batches < 1:
        parser.error("--max-batches must be positive")
    if args.max_attempts_per_batch < 1:
        parser.error("--max-attempts-per-batch must be positive")
    try:
        return execute(args)
    except KeyboardInterrupt:
        print("collection interrupted; completed batch checkpoint is preserved", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
