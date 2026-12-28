from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

REPOSITORY = Path(__file__).resolve().parents[2]
if str(REPOSITORY) not in sys.path:
    sys.path.insert(0, str(REPOSITORY))

from experiments.dataset_collection.main_pipeline import (
    CHECKPOINT_WINDOWS,
    MAIN_PLAN_SCHEMA_VERSION,
    build_collection_plan,
    consolidate_batches,
    new_checkpoint,
    read_json,
    validate_checkpoint,
    validate_collection_plan,
    write_json_atomic,
)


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
) -> tuple[bool, Path, Path, str | None]:
    batch_id = str(batch["batch_id"])
    metadata_path, output_path = _batch_output_paths(root, batch_id, attempt)
    if output_path.is_dir():
        try:
            validation = read_json(output_path / "validation.json")
            if (validation.get("issues") == []
                    and int(validation.get("valid_window_count", -1)) == int(batch["planned_windows"])):
                return True, metadata_path, output_path, None
        except (OSError, ValueError, KeyError):
            pass
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.mkdir(exist_ok=False)
    output_path.mkdir(exist_ok=False)
    runs = batch["run_groups"]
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
        expected = int(batch["planned_windows"])
        if validation.get("issues") != [] or int(validation.get("valid_window_count", -1)) != expected:
            return False, metadata_path, output_path, "batch validation did not accept every planned window"
    except (OSError, ValueError, KeyError) as exc:
        return False, metadata_path, output_path, f"batch artifacts are incomplete: {type(exc).__name__}"
    return True, metadata_path, output_path, None


def _accepted_artifacts(root: Path, checkpoint: dict[str, Any]) -> list[tuple[str, Path, int]]:
    artifacts: list[tuple[str, Path, int]] = []
    for completed in checkpoint["completed_batches"]:
        artifacts.append((
            completed["batch_id"],
            Path(completed["output_directory"]),
            int(completed["valid_windows"]),
        ))
    return artifacts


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

    completed_ids = {item["batch_id"] for item in checkpoint["completed_batches"]}
    failed_ids = {item["batch_id"] for item in checkpoint["failed_batches"]}
    processed = 0
    for batch in plan["batches"]:
        batch_id = batch["batch_id"]
        if batch_id in completed_ids:
            continue
        if processed >= args.max_batches:
            break
        previous_failures = [item for item in checkpoint["failed_batches"] if item["batch_id"] == batch_id]
        if previous_failures and not args.retry_failed:
            print(f"batch {batch_id} is failed; resume with --retry-failed", file=sys.stderr)
            return 2
        attempt = len(previous_failures) + 1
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
        replacement = attempt > 1
        success, metadata_path, output_path, error = _run_batch(
            repository=repository,
            root=root,
            batch=batch,
            attempt=attempt,
            base_port=args.base_port + int(batch["batch_index"]),
            duration_seconds=int(plan["windows_per_run"]) * 60,
            replacement=replacement,
        )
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

        planned_groups = [
            f"{run['run_group_id']}-replacement-{attempt:02d}" if replacement else run["run_group_id"]
            for run in batch["run_groups"]
        ]
        if set(planned_groups) & set(checkpoint["accepted_run_groups"]):
            raise ValueError("batch would duplicate an accepted run group")
        checkpoint["completed_batches"].append({
            "batch_id": batch_id,
            "attempt": attempt,
            "replacement": replacement,
            "metadata_directory": str(metadata_path),
            "output_directory": str(output_path),
            "valid_windows": int(batch["planned_windows"]),
            "run_groups": planned_groups,
        })
        checkpoint["failed_batches"] = [
            item for item in checkpoint["failed_batches"] if item["batch_id"] != batch_id
        ]
        checkpoint["accepted_run_groups"].extend(planned_groups)
        checkpoint["valid_window_count"] += int(batch["planned_windows"])
        write_json_atomic(checkpoint_path, checkpoint)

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
    parser.add_argument("--max-batches", type=int, default=10)
    args = parser.parse_args()
    if args.max_batches < 1:
        parser.error("--max-batches must be positive")
    try:
        return execute(args)
    except KeyboardInterrupt:
        print("collection interrupted; completed batch checkpoint is preserved", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
