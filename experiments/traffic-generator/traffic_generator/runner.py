from __future__ import annotations

import json
import math
import threading
import time
import urllib.error
import uuid
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .client import AuthenticationError, HttpClient
from .models import Credentials, ExecutionLimits, RequestResult, RequestSpec, ScenarioPlan
from .target import LocalTarget


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_string(value: datetime | None) -> str | None:
    return value.isoformat().replace("+00:00", "Z") if value else None


@dataclass(frozen=True)
class RunConfiguration:
    target_url: str
    limits: ExecutionLimits
    output_directory: Path
    run_group_id: str | None = None
    align_window: bool = False
    application_profile: str | None = None


class TrafficRunner:
    def __init__(self, configuration: RunConfiguration, credentials: Credentials | None = None):
        self.configuration = configuration
        self.target = LocalTarget(configuration.target_url)
        self.credentials = credentials

    def run(self, plan: ScenarioPlan, *, run_id: str | None = None) -> dict[str, Any]:
        if len(plan.requests) > self.configuration.limits.request_count:
            raise ValueError("Scenario plan exceeds the configured request-count limit")
        if plan.duration_seconds > self.configuration.limits.duration_seconds:
            raise ValueError("Scenario duration exceeds the configured duration limit")
        if self.configuration.align_window:
            window_count = self.configuration.limits.duration_seconds / 60.0
            if window_count < 1 or not math.isclose(window_count, round(window_count)):
                raise ValueError("Aligned runs must use one or more complete 60-second feature windows")
        maximum_starts = int(self.configuration.limits.duration_seconds
                             * self.configuration.limits.max_rate_per_second) + 1
        if len(plan.requests) > maximum_starts:
            raise ValueError("Scenario plan cannot fit within the configured duration and rate limits")
        if any(request.scheduled_offset_seconds >= self.configuration.limits.duration_seconds
               for request in plan.requests):
            raise ValueError("Scenario contains a request outside the configured duration limit")

        identifier = run_id or str(uuid.uuid4())
        executor = ThreadPoolExecutor(max_workers=self.configuration.limits.concurrency,
                                      thread_name_prefix="traffic-generator")
        self._warm_executor(executor, self.configuration.limits.concurrency)
        planned_start = self._planned_start()
        planned_end = planned_start + timedelta(seconds=self.configuration.limits.duration_seconds)
        metadata: dict[str, Any] = {
            "schema_version": "traffic-generator/1.0.0",
            "run_id": identifier,
            "run_group_id": self.configuration.run_group_id or str(uuid.uuid4()),
            "scenario_id": plan.scenario_id,
            "ground_truth_label": plan.ground_truth_label,
            "ground_truth_source": "scenario_configuration",
            "behavior_class": plan.behavior_class,
            "seed": plan.seed,
            "target": {"origin": self.target.origin, "loopback_only": True},
            "application_profile": self.configuration.application_profile,
            "scenario_parameters": plan.parameters,
            "planned_start_utc": utc_string(planned_start),
            "planned_end_utc": utc_string(planned_end),
            "alignment": self._alignment_metadata(planned_start),
            "limits": {
                "duration_seconds": self.configuration.limits.duration_seconds,
                "request_count": self.configuration.limits.request_count,
                "concurrency": self.configuration.limits.concurrency,
                "max_rate_per_second": self.configuration.limits.max_rate_per_second,
                "timeout_seconds": self.configuration.limits.timeout_seconds,
            },
            "planned_request_count": len(plan.requests),
            "requests": [],
        }

        # `_planned_start` returns the exact UTC boundary used by alignment
        # metadata.  Capture one wall/monotonic pair and map that boundary onto
        # the monotonic clock.  Previously requests were anchored to the time
        # after the boundary wait, so a startup delay shifted a request at the
        # final scheduled offset into the next canonical window.
        actual_start = utc_now()
        started_mono = time.monotonic()
        schedule_start_mono = self._schedule_anchor(planned_start, actual_start, started_mono)
        execution_seconds = self.configuration.limits.duration_seconds
        # A test or an externally delayed caller may hand us a boundary that is
        # already in the past.  Keep the drain window usable in that case; for
        # normal aligned runs this is exactly the canonical planned end.
        run_deadline = max(schedule_start_mono + execution_seconds, started_mono)
        drain_deadline = run_deadline + self.configuration.limits.timeout_seconds
        stop_event = threading.Event()
        results: list[RequestResult] = []
        interrupted = False
        futures: dict[Future[RequestResult | None], RequestSpec] = {}
        launched: list[RequestSpec] = []
        in_flight: list[RequestSpec] = []
        abandoned: list[RequestSpec] = []
        clients: list[HttpClient] = []
        clients_lock = threading.Lock()
        client_local = threading.local()

        def execute(spec: RequestSpec) -> RequestResult:
            started = utc_now()
            request_mono = time.monotonic()
            try:
                client = getattr(client_local, "client", None)
                if client is None:
                    client = HttpClient(self.target, self.configuration.limits.timeout_seconds, self.credentials)
                    client_local.client = client
                    with clients_lock:
                        clients.append(client)
                response = client.request(spec)
                outcome = f"http_{response.status // 100}xx"
                return RequestResult(spec.sequence, spec.method, spec.path, spec.scheduled_offset_seconds,
                                     started, utc_now(), (time.monotonic() - request_mono) * 1000,
                                     response.status, outcome)
            except AuthenticationError as exc:
                return self._failed_result(spec, started, request_mono, "authentication_error", exc)
            except (TimeoutError, urllib.error.URLError, OSError) as exc:
                return self._failed_result(spec, started, request_mono,
                                           "timeout" if isinstance(exc, TimeoutError) else "transport_error", exc)
            except Exception as exc:  # retain a bounded result for one bad request
                return self._failed_result(spec, started, request_mono, "request_error", exc)

        def execute_at(spec: RequestSpec, due: float) -> RequestResult | None:
            remaining = due - time.monotonic()
            if remaining > 0 and stop_event.wait(remaining):
                return None
            if stop_event.is_set():
                return None
            return execute(spec)

        try:
            min_interval = 1.0 / self.configuration.limits.max_rate_per_second
            next_due = started_mono
            for spec in plan.requests:
                if not self._wait_until(started_mono, stop_event, float("inf")):
                    break
                due = max(schedule_start_mono + spec.scheduled_offset_seconds, next_due)
                futures[executor.submit(execute_at, spec, due)] = spec
                launched.append(spec)
                next_due = due + min_interval
            while futures and time.monotonic() < drain_deadline:
                done, _ = wait(tuple(futures), timeout=max(0.0, drain_deadline - time.monotonic()),
                               return_when=FIRST_COMPLETED)
                if not done:
                    break
                for future in done:
                    spec = futures.pop(future)
                    result = future.result()
                    if result is not None:
                        results.append(result)
                    else:
                        abandoned.append(spec)
        except KeyboardInterrupt:
            interrupted = True
            stop_event.set()
        finally:
            for future, spec in list(futures.items()):
                if future.done():
                    futures.pop(future)
                    result = future.result()
                    if result is not None:
                        results.append(result)
                    else:
                        abandoned.append(spec)
                elif future.cancel():
                    futures.pop(future)
                    abandoned.append(spec)
                elif future.running():
                    futures.pop(future)
                    in_flight.append(spec)
                else:
                    futures.pop(future)
                    abandoned.append(spec)
            executor.shutdown(wait=not in_flight, cancel_futures=True)
            if not in_flight:
                for client in clients:
                    client.close()

        actual_end = utc_now()
        results.sort(key=lambda result: result.sequence)
        metadata["actual_start_utc"] = utc_string(actual_start)
        metadata["actual_end_utc"] = utc_string(actual_end)
        metadata["actual_request_count"] = len(results)
        metadata["launched_request_count"] = len(launched)
        metadata["completed_request_count"] = len(results)
        metadata["in_flight_request_count"] = len(in_flight)
        metadata["abandoned_request_count"] = len(abandoned)
        metadata["unscheduled_request_count"] = len(plan.requests) - len(launched)
        metadata["in_flight_sequences"] = [request.sequence for request in in_flight]
        metadata["abandoned_sequences"] = [request.sequence for request in abandoned]
        metadata["unscheduled_sequences"] = [
            request.sequence for request in plan.requests if request not in launched
        ]
        metadata["authentication_request_count"] = sum(
            client.authentication_request_count for client in clients
        )
        metadata["completion_status"] = "interrupted" if interrupted else (
            "completed" if len(results) == len(plan.requests) else "duration_limit_reached"
        )
        metadata["counts"] = self._counts(results, len(plan.requests))
        metadata["requests"] = [result.to_metadata() for result in results]
        self._write_metadata(metadata, identifier)
        return metadata

    @staticmethod
    def _failed_result(spec: RequestSpec, started: datetime, request_mono: float,
                       outcome: str, exc: Exception) -> RequestResult:
        return RequestResult(spec.sequence, spec.method, spec.path, spec.scheduled_offset_seconds,
                             started, utc_now(), (time.monotonic() - request_mono) * 1000,
                             None, outcome, type(exc).__name__)

    @staticmethod
    @staticmethod
    def _warm_executor(executor: ThreadPoolExecutor, worker_count: int) -> None:
        barrier = threading.Barrier(worker_count + 1)
        warmups = [executor.submit(barrier.wait) for _ in range(worker_count)]
        barrier.wait()
        for warmup in warmups:
            warmup.result()

    @staticmethod
    def _wait_until(due: float, stop_event: threading.Event, deadline: float) -> bool:
        while True:
            remaining = min(due, deadline) - time.monotonic()
            if remaining <= 0:
                return time.monotonic() < deadline
            if stop_event.wait(min(remaining, 0.25)):
                return False

    def _planned_start(self) -> datetime:
        now = utc_now()
        if not self.configuration.align_window:
            return now
        next_minute = now.replace(second=0, microsecond=0) + timedelta(minutes=1)
        wait_seconds = (next_minute - now).total_seconds()
        stop = threading.Event()
        self._wait_until(time.monotonic() + wait_seconds, stop, time.monotonic() + wait_seconds + 0.1)
        return next_minute

    @staticmethod
    def _schedule_anchor(
            planned_start: datetime, wall_now: datetime, monotonic_now: float
    ) -> float:
        """Map the canonical planned UTC boundary onto the monotonic clock."""
        planned_offset = max(0.0, (wall_now - planned_start).total_seconds())
        return monotonic_now - planned_offset

    def _alignment_metadata(self, planned_start: datetime) -> dict[str, Any]:
        if not self.configuration.align_window:
            return {"enabled": False, "window_start_utc": None, "window_end_utc": None}
        window_end = planned_start + timedelta(seconds=60)
        window_count = int(self.configuration.limits.duration_seconds // 60)
        return {
            "enabled": True,
            "window_duration_seconds": 60,
            "window_start_utc": utc_string(planned_start),
            "window_end_utc": utc_string(window_end),
            "window_count": window_count,
            "windows": [
                {
                    "index": index,
                    "window_start_utc": utc_string(planned_start + timedelta(seconds=index * 60)),
                    "window_end_utc": utc_string(planned_start + timedelta(seconds=(index + 1) * 60)),
                }
                for index in range(window_count)
            ],
            "feature_schema": "api-behavior-window/1.0.0",
            "request_timestamps_are_expected_to_be_in_window": True,
        }

    def _write_metadata(self, metadata: dict[str, Any], run_id: str) -> None:
        run_directory = self.configuration.output_directory / run_id
        run_directory.mkdir(parents=True, exist_ok=True)
        destination = run_directory / "run-metadata.json"
        temporary = destination.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temporary.replace(destination)

    @staticmethod
    def _counts(results: list[RequestResult], planned: int) -> dict[str, int]:
        counts = {"planned": planned, "executed": len(results), "http_2xx": 0, "http_3xx": 0,
                  "http_4xx": 0, "http_5xx": 0, "timeout": 0, "transport_error": 0,
                  "authentication_error": 0, "request_error": 0}
        for result in results:
            if result.outcome in counts:
                counts[result.outcome] += 1
        return counts
