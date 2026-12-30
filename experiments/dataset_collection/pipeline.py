from __future__ import annotations

import ipaddress
import json
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_TRAFFIC_GENERATOR_ROOT = Path(__file__).resolve().parents[1] / "traffic-generator"
if str(_TRAFFIC_GENERATOR_ROOT) not in sys.path:
    sys.path.insert(0, str(_TRAFFIC_GENERATOR_ROOT))

from traffic_generator.models import Credentials, ExecutionLimits  # noqa: E402
from traffic_generator.runner import RunConfiguration, TrafficRunner  # noqa: E402
from traffic_generator.scenarios import build_scenario, scenario_ids  # noqa: E402


DATASET_SCHEMA_VERSION = "behavior-dataset/1.0.0"
FEATURE_SCHEMA_ID = "api-behavior-window/1.0.0"
WINDOW_SECONDS = 60
PILOT_SCENARIOS = (
    "normal",
    "legitimate_high_frequency",
    "benign_burst",
    "varied_endpoints_methods",
    "occasional_benign_errors",
    "normal",
    "excessive_request_activity",
    "endpoint_diversity",
    "abnormal_error_rate",
    "combined_behavioral_anomalies",
    "excessive_request_activity",
    "abnormal_error_rate",
)
SMOKE_SCENARIOS = ("normal", "abnormal_error_rate")


@dataclass(frozen=True)
class PilotRun:
    index: int
    scenario_id: str
    seed: int
    run_group_id: str


def ensure_loopback_target(target: str) -> None:
    parsed = urlparse(target)
    if parsed.scheme != "http" or parsed.username or parsed.password:
        raise ValueError("The experimental target must be an unauthenticated loopback HTTP origin")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("The experimental target must be an origin, not a path or URL with credentials")
    if not parsed.hostname or not ipaddress.ip_address(parsed.hostname).is_loopback:
        raise ValueError("The experimental target must resolve to a loopback IP address")


def pilot_runs(count: int = 12, *, seed: int = 20261228) -> tuple[PilotRun, ...]:
    if count < 12:
        raise ValueError("The pilot requires at least 12 independent runs")
    return tuple(
        PilotRun(
            index=index,
            scenario_id=PILOT_SCENARIOS[index % len(PILOT_SCENARIOS)],
            seed=seed + index,
            run_group_id=f"pilot-{index + 1:02d}-{uuid.uuid4()}",
        )
        for index in range(count)
    )


def smoke_runs(*, seed: int = 20261228) -> tuple[PilotRun, ...]:
    return tuple(
        PilotRun(
            index=index,
            scenario_id=scenario_id,
            seed=seed + index,
            run_group_id=f"smoke-{index + 1:02d}-{uuid.uuid4()}",
        )
        for index, scenario_id in enumerate(SMOKE_SCENARIOS)
    )


def replacement_runs(
    selected_scenarios: tuple[str, ...], *, seed: int = 20261228,
    run_group_ids: tuple[str, ...] = (), run_seeds: tuple[int, ...] = (),
) -> tuple[PilotRun, ...]:
    if not selected_scenarios:
        raise ValueError("At least one replacement scenario is required")
    if len(set(selected_scenarios)) != len(selected_scenarios):
        raise ValueError("Replacement scenarios must be unique")
    if run_group_ids and len(run_group_ids) != len(selected_scenarios):
        raise ValueError("run-group ID count must match the selected scenarios")
    if run_seeds and len(run_seeds) != len(selected_scenarios):
        raise ValueError("run seed count must match the selected scenarios")
    unknown = set(selected_scenarios) - set(scenario_ids())
    if unknown:
        raise ValueError(f"Unknown replacement scenario: {sorted(unknown)[0]}")
    return tuple(
        PilotRun(
            index=index,
            scenario_id=scenario_id,
            run_group_id=(run_group_ids[index] if run_group_ids
                          else f"replacement-{index + 1:02d}-{uuid.uuid4()}"),
            seed=run_seeds[index] if run_seeds else seed + index,
        )
        for index, scenario_id in enumerate(selected_scenarios)
    )


def _instant(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include a UTC offset")
    return parsed.astimezone(timezone.utc)


def validate_generator_metadata(metadata: dict[str, Any], *, expected_run_id: str | None = None) -> None:
    """Reject metadata that cannot be reconciled to complete canonical windows.

    This validation intentionally reads request paths only for structural checks. The
    exporter never copies paths, IPs, credentials, or bodies into dataset artifacts.
    """
    required = ("schema_version", "run_id", "run_group_id", "scenario_id", "ground_truth_label",
                "ground_truth_source", "target", "alignment", "limits", "requests",
                "completion_status", "counts")
    for field in required:
        if field not in metadata:
            raise ValueError(f"missing metadata field: {field}")
    if metadata["schema_version"] != "traffic-generator/1.0.0":
        raise ValueError("unsupported traffic-generator metadata schema")
    if expected_run_id is not None and metadata["run_id"] != expected_run_id:
        raise ValueError("run identifier does not match its directory")
    if not str(metadata["run_group_id"]).strip():
        raise ValueError("run_group_id must be non-empty")
    if metadata["ground_truth_label"] not in {"normal", "anomalous"}:
        raise ValueError("ground truth label is invalid")
    if metadata["ground_truth_source"] != "scenario_configuration":
        raise ValueError("ground truth must come from scenario configuration")
    target = metadata["target"]
    if target.get("loopback_only") is not True:
        raise ValueError("run was not marked loopback-only")
    ensure_loopback_target(str(target.get("origin", "")))
    if metadata["completion_status"] != "completed":
        raise ValueError("run did not complete")
    limits = metadata["limits"]
    duration = float(limits["duration_seconds"])
    if duration < WINDOW_SECONDS or duration % WINDOW_SECONDS != 0:
        raise ValueError("run duration must contain complete 60-second windows")
    alignment = metadata["alignment"]
    if alignment.get("enabled") is not True or alignment.get("feature_schema") != FEATURE_SCHEMA_ID:
        raise ValueError("run is not aligned to the canonical feature schema")
    windows = alignment.get("windows")
    expected_windows = int(duration // WINDOW_SECONDS)
    if not isinstance(windows, list) or len(windows) != expected_windows:
        raise ValueError("alignment does not describe every consecutive 60-second window")
    for index, window in enumerate(windows):
        start = _instant(window["window_start_utc"], "window_start_utc")
        end = _instant(window["window_end_utc"], "window_end_utc")
        if window.get("index") != index or (end - start).total_seconds() != WINDOW_SECONDS:
            raise ValueError("alignment contains a non-canonical window")
        if index and start != _instant(windows[index - 1]["window_end_utc"], "window_end_utc"):
            raise ValueError("alignment windows are not consecutive")
    requests = metadata["requests"]
    planned = int(metadata.get("planned_request_count", -1))
    actual = int(metadata.get("actual_request_count", -1))
    if planned < 1 or actual != planned or len(requests) != planned:
        raise ValueError("request counts do not describe a complete run")
    if any(int(metadata.get(field, -1)) != 0 for field in
           ("in_flight_request_count", "abandoned_request_count", "unscheduled_request_count")):
        raise ValueError("run has in-flight, abandoned, or unscheduled requests")
    if int(metadata["counts"].get("executed", -1)) != planned:
        raise ValueError("executed request count does not match the plan")
    sequences: list[int] = []
    for request in requests:
        sequence = int(request["sequence"])
        started = _instant(request["started_at_utc"], "started_at_utc")
        completed = _instant(request["completed_at_utc"], "completed_at_utc")
        if completed < started or request.get("status") is None:
            raise ValueError("request result is incomplete")
        if not str(request.get("outcome", "")).startswith("http_"):
            raise ValueError("request result has a non-HTTP outcome")
        sequences.append(sequence)
    if sorted(sequences) != list(range(1, planned + 1)):
        raise ValueError("request sequences are incomplete or duplicated")


def collect_pilot(
    *,
    target: str,
    output: Path,
    duration_seconds: float = 300.0,
    runs: int = 12,
    seed: int = 20261228,
    credentials: Credentials | None = None,
    smoke_test: bool = False,
    replacement_scenarios: tuple[str, ...] | None = None,
    replacement_run_group_ids: tuple[str, ...] = (),
    replacement_seeds: tuple[int, ...] = (),
) -> list[dict[str, Any]]:
    ensure_loopback_target(target)
    if smoke_test:
        if replacement_scenarios:
            raise ValueError("smoke-test and replacement scenario selection are mutually exclusive")
        if runs != 2 or duration_seconds != WINDOW_SECONDS:
            raise ValueError("smoke-test mode requires exactly two 60-second runs")
        run_specs = smoke_runs(seed=seed)
    elif replacement_scenarios:
        if runs != len(replacement_scenarios):
            raise ValueError("replacement run count must match the selected scenarios")
        run_specs = replacement_runs(
            replacement_scenarios, seed=seed,
            run_group_ids=replacement_run_group_ids, run_seeds=replacement_seeds,
        )
    else:
        run_specs = pilot_runs(runs, seed=seed)
    if duration_seconds < WINDOW_SECONDS or duration_seconds % WINDOW_SECONDS != 0:
        raise ValueError("pilot duration must contain complete 60-second windows")
    output.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    for spec in run_specs:
        try:
            plan = build_scenario(spec.scenario_id, seed=spec.seed, duration_seconds=duration_seconds)
            limits = ExecutionLimits(
                duration_seconds=duration_seconds,
                request_count=max(len(plan.requests), 1),
                concurrency=4,
                max_rate_per_second=20.0,
                timeout_seconds=5.0,
            )
            metadata = TrafficRunner(
                RunConfiguration(
                    target_url=target,
                    limits=limits,
                    output_directory=output,
                    run_group_id=spec.run_group_id,
                    align_window=True,
                    application_profile="experimental",
                ),
                credentials=credentials,
            ).run(plan)
            validate_generator_metadata(metadata)
            results.append(metadata)
        except Exception as exc:  # preserve independent groups for strict export/recovery
            failures.append({
                "run_group_id": spec.run_group_id,
                "scenario_id": spec.scenario_id,
                "seed": spec.seed,
                "error_type": type(exc).__name__,
                "error": str(exc),
            })
    if failures:
        (output / "collection-failures.json").write_text(
            json.dumps({
                "schema_version": "traffic-generator/collection-failures/1.0.0",
                "failures": failures,
            }, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return results
