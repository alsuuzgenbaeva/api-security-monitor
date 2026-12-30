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
from typing import Any, Callable

from .client import AuthenticationError, HttpClient
from .models import Credentials, ExecutionLimits, RequestResult, RequestSpec, ScenarioPlan
from .target import LocalTarget
from .timing import (
    CANONICAL_WINDOW_SECONDS,
    WINDOW_BOUNDARY_MARGIN_SECONDS,
    WINDOW_FINALIZATION_GRACE_SECONDS,
)


class DispatchTimingError(RuntimeError):
    """A monitored request could not start inside its assigned UTC window."""

    def __init__(self, message: str, details: dict[str, Any] | None = None):
        self.details = details or {}
        suffix = f"; diagnostics={json.dumps(self.details, sort_keys=True)}" if self.details else ""
        super().__init__(message + suffix)


class SchedulerTimingError(ValueError):
    """The authoritative schedule cannot be dispatched at the true timestamp."""

    def __init__(self, message: str, details: dict[str, Any] | None = None):
        self.details = details or {}
        suffix = f"; diagnostics={json.dumps(self.details, sort_keys=True)}" if self.details else ""
        super().__init__(message + suffix)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_string(value: datetime | None) -> str | None:
    return value.isoformat().replace("+00:00", "Z") if value else None


class _RealClock:
    def monotonic(self) -> float:
        return time.monotonic()

    def utc_now(self) -> datetime:
        return utc_now()

    @staticmethod
    def wait(stop_event: threading.Event, seconds: float) -> bool:
        return stop_event.wait(seconds)


@dataclass(frozen=True)
class RunConfiguration:
    target_url: str
    limits: ExecutionLimits
    output_directory: Path
    run_group_id: str | None = None
    align_window: bool = False
    application_profile: str | None = None


class TrafficRunner:
    def __init__(self, configuration: RunConfiguration, credentials: Credentials | None = None,
                 *, clock: Any | None = None, client_factory: Callable[..., HttpClient] | None = None):
        self.configuration = configuration
        self.target = LocalTarget(configuration.target_url)
        self.credentials = credentials
        self._clock = clock or _RealClock()
        self._client_factory = client_factory or HttpClient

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
        execution_seconds = self.configuration.limits.duration_seconds
        scheduled_requests, scheduler_metadata = self._prepare_schedule(
            plan.requests,
            execution_seconds,
            self.configuration.limits.max_rate_per_second,
            aligned=self.configuration.align_window,
        )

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
            "scheduler": scheduler_metadata,
            "requests": [],
        }

        # `_planned_start` returns the exact UTC boundary used by alignment
        # metadata.  Capture one wall/monotonic pair and map that boundary onto
        # the monotonic clock.  Previously requests were anchored to the time
        # after the boundary wait, so a startup delay shifted a request at the
        # final scheduled offset into the next canonical window.
        actual_start = self._clock.utc_now()
        started_mono = self._clock.monotonic()
        schedule_start_mono = self._schedule_anchor(planned_start, actual_start, started_mono)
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
        drain_deadline_exceeded = False
        clients: list[HttpClient] = []
        clients_lock = threading.Lock()
        client_local = threading.local()
        cleanup_exception: BaseException | None = None

        def execute(spec: RequestSpec) -> RequestResult:
            started = self._clock.utc_now()
            request_mono = self._clock.monotonic()
            request_started = started
            client: HttpClient | None = None
            try:
                client = getattr(client_local, "client", None)
                if client is None:
                    client = self._client_factory(
                        self.target, self.configuration.limits.timeout_seconds, self.credentials
                    )
                    client_local.client = client
                    with clients_lock:
                        clients.append(client)
                response = client.request(spec)
                request_started = client.last_request_started_at_utc or started
                outcome = f"http_{response.status // 100}xx"
                if (self.configuration.align_window
                        and schedule_start_mono + execution_seconds > started_mono):
                    self._validate_dispatch_timestamp(
                        spec, request_started, planned_start, execution_seconds
                    )
                return RequestResult(spec.sequence, spec.method, spec.path, spec.scheduled_offset_seconds,
                                     request_started, self._clock.utc_now(),
                                     (self._clock.monotonic() - request_mono) * 1000,
                                     response.status, outcome)
            except AuthenticationError as exc:
                return self._failed_result(spec, request_started, request_mono, "authentication_error", exc)
            except DispatchTimingError:
                raise
            except (TimeoutError, urllib.error.URLError, OSError) as exc:
                return self._failed_result(spec, request_started, request_mono,
                                           "timeout" if isinstance(exc, TimeoutError) else "transport_error", exc)
            except Exception as exc:  # retain a bounded result for one bad request
                return self._failed_result(spec, request_started, request_mono, "request_error", exc)

        def execute_at(
                spec: RequestSpec, due: float,
                previous_dispatch_mono: float | None,
                rate_limit_deadline_mono: float | None,
        ) -> RequestResult | None:
            remaining = due - self._clock.monotonic()
            if remaining > 0 and self._clock.wait(stop_event, remaining):
                return None
            if stop_event.is_set():
                return None
            if self.configuration.align_window and schedule_start_mono + execution_seconds > started_mono:
                window_index = int(spec.scheduled_offset_seconds // CANONICAL_WINDOW_SECONDS)
                window_end = min(
                    execution_seconds,
                    (window_index + 1) * CANONICAL_WINDOW_SECONDS,
                )
                current_mono = self._clock.monotonic()
                canonical_deadline = schedule_start_mono + window_end
                if current_mono >= canonical_deadline:
                    raise SchedulerTimingError(
                        "request dispatch missed its canonical window",
                        self._timing_diagnostics(
                            spec=spec,
                            adjusted_offset=spec.scheduled_offset_seconds,
                            current_mono=current_mono,
                            schedule_start_mono=schedule_start_mono,
                            started_mono=started_mono,
                            window_end=window_end,
                            previous_dispatch_mono=previous_dispatch_mono,
                            rate_limit_deadline_mono=rate_limit_deadline_mono,
                            reason="runtime_dispatch_at_or_after_window_end",
                        ),
                    )
            return execute(spec)

        try:
            # `_prepare_schedule` is the one authoritative rate-limited schedule.
            # Do not apply a second cumulative deadline here: adding a binary
            # floating-point interval to every prior request can move an exact
            # planned boundary (for example 59.0) past its canonical window.
            previous_due: float | None = None
            rate_interval = 1.0 / self.configuration.limits.max_rate_per_second
            for spec in scheduled_requests:
                if not self._wait_until(started_mono, stop_event, float("inf")):
                    break
                due_offset = spec.scheduled_offset_seconds
                due = schedule_start_mono + due_offset
                rate_limit_deadline = (
                    previous_due + rate_interval if previous_due is not None else None
                )
                futures[executor.submit(
                    execute_at, spec, due, previous_due, rate_limit_deadline
                )] = spec
                launched.append(spec)
                previous_due = due
            while futures and self._clock.monotonic() < drain_deadline:
                done, _ = wait(tuple(futures), timeout=max(0.0, drain_deadline - self._clock.monotonic()),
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
            drain_deadline_exceeded = bool(futures)
        except KeyboardInterrupt:
            interrupted = True
            stop_event.set()
        finally:
            # Do not export while a scheduled request is still running. HTTP
            # calls have the configured timeout, and execute_at observes the
            # stop event, so this remains bounded while preserving every true
            # request timestamp and outcome.
            executor.shutdown(wait=True, cancel_futures=True)
            for future, spec in list(futures.items()):
                futures.pop(future)
                if future.cancelled():
                    abandoned.append(spec)
                    continue
                try:
                    result = future.result()
                except BaseException as exc:
                    cleanup_exception = cleanup_exception or exc
                    abandoned.append(spec)
                    continue
                if result is not None:
                    results.append(result)
                else:
                    abandoned.append(spec)
            for client in clients:
                client.close()

        if cleanup_exception is not None:
            raise cleanup_exception

        if self.configuration.align_window and not interrupted:
            finalization_deadline = self._finalization_deadline(
                schedule_start_mono, execution_seconds
            )
            self._wait_until(
                finalization_deadline,
                stop_event,
                finalization_deadline + 0.1,
            )

        actual_end = self._clock.utc_now()
        results.sort(key=lambda result: result.sequence)
        metadata["actual_start_utc"] = utc_string(actual_start)
        metadata["actual_end_utc"] = utc_string(actual_end)
        metadata["actual_request_count"] = len(results)
        metadata["launched_request_count"] = len(launched)
        metadata["completed_request_count"] = len(results)
        metadata["in_flight_request_count"] = len(in_flight)
        metadata["drain_deadline_exceeded"] = drain_deadline_exceeded
        metadata["abandoned_request_count"] = len(abandoned)
        metadata["unscheduled_request_count"] = len(plan.requests) - len(launched)
        metadata["in_flight_sequences"] = [request.sequence for request in in_flight]
        metadata["abandoned_sequences"] = [request.sequence for request in abandoned]
        launched_sequences = {request.sequence for request in launched}
        metadata["unscheduled_sequences"] = [
            request.sequence for request in plan.requests if request.sequence not in launched_sequences
        ]
        metadata["authentication_request_count"] = sum(
            client.authentication_request_count for client in clients
        )
        metadata["completion_status"] = "interrupted" if interrupted else (
            "duration_limit_reached" if drain_deadline_exceeded else
            ("completed" if len(results) == len(plan.requests) else "duration_limit_reached")
        )
        metadata["counts"] = self._counts(results, len(plan.requests))
        metadata["requests"] = [result.to_metadata() for result in results]
        self._write_metadata(metadata, identifier)
        return metadata

    def _failed_result(self, spec: RequestSpec, started: datetime, request_mono: float,
                       outcome: str, exc: Exception) -> RequestResult:
        return RequestResult(spec.sequence, spec.method, spec.path, spec.scheduled_offset_seconds,
                             started, self._clock.utc_now(),
                             (self._clock.monotonic() - request_mono) * 1000,
                             None, outcome, type(exc).__name__)

    @staticmethod
    def _validate_dispatch_timestamp(
            spec: RequestSpec, started: datetime, planned_start: datetime, duration: float
    ) -> None:
        if duration <= 0:
            return
        schedule_offset = (started - planned_start).total_seconds()
        if schedule_offset < 0:
            raise DispatchTimingError(
                "request dispatch started before its canonical window",
                {"actual_offset_seconds": schedule_offset, "planned_start_utc": utc_string(planned_start)},
            )
        window_index = int(spec.scheduled_offset_seconds // CANONICAL_WINDOW_SECONDS)
        window_end = min(duration, (window_index + 1) * CANONICAL_WINDOW_SECONDS)
        if schedule_offset >= window_end:
            raise DispatchTimingError(
                "request dispatch started outside its canonical window",
                {
                    "actual_offset_seconds": schedule_offset,
                    "canonical_window_index": window_index,
                    "canonical_window_end_seconds": window_end,
                    "planned_offset_seconds": spec.scheduled_offset_seconds,
                    "planned_start_utc": utc_string(planned_start),
                },
            )

    def _timing_diagnostics(
            self, *, spec: RequestSpec, adjusted_offset: float, current_mono: float,
            schedule_start_mono: float, started_mono: float, window_end: float,
            previous_dispatch_mono: float | None, rate_limit_deadline_mono: float | None,
            reason: str,
    ) -> dict[str, Any]:
        window_index = int(spec.scheduled_offset_seconds // CANONICAL_WINDOW_SECONDS)
        return {
            "reason": reason,
            "sequence": spec.sequence,
            "planned_offset_seconds": spec.scheduled_offset_seconds,
            "adjusted_offset_seconds": adjusted_offset,
            "current_monotonic": current_mono,
            "schedule_start_monotonic": schedule_start_mono,
            "started_monotonic": started_mono,
            "previous_dispatch_monotonic": previous_dispatch_mono,
            "rate_limit_deadline_monotonic": rate_limit_deadline_mono,
            "canonical_window_index": window_index,
            "canonical_window_start_seconds": window_index * CANONICAL_WINDOW_SECONDS,
            "canonical_window_end_seconds": window_end,
            "planning_boundary_margin_seconds": WINDOW_BOUNDARY_MARGIN_SECONDS,
            "rate_limit_mode": "authoritative_prepared_schedule",
        }

    @staticmethod
    def _warm_executor(executor: ThreadPoolExecutor, worker_count: int) -> None:
        barrier = threading.Barrier(worker_count + 1)
        warmups = [executor.submit(barrier.wait) for _ in range(worker_count)]
        barrier.wait()
        for warmup in warmups:
            warmup.result()

    def _wait_until(self, due: float, stop_event: threading.Event, deadline: float) -> bool:
        while True:
            remaining = min(due, deadline) - self._clock.monotonic()
            if remaining <= 0:
                return self._clock.monotonic() < deadline
            if self._clock.wait(stop_event, min(remaining, 0.25)):
                return False

    def _planned_start(self) -> datetime:
        now = self._clock.utc_now()
        if not self.configuration.align_window:
            return now
        next_minute = now.replace(second=0, microsecond=0) + timedelta(minutes=1)
        wait_seconds = (next_minute - now).total_seconds()
        stop = threading.Event()
        current = self._clock.monotonic()
        self._wait_until(current + wait_seconds, stop, current + wait_seconds + 0.1)
        return next_minute

    @staticmethod
    def _schedule_anchor(
            planned_start: datetime, wall_now: datetime, monotonic_now: float
    ) -> float:
        """Map the canonical planned UTC boundary onto the monotonic clock."""
        planned_offset = max(0.0, (wall_now - planned_start).total_seconds())
        return monotonic_now - planned_offset

    @staticmethod
    def _prepare_schedule(
            requests: tuple[RequestSpec, ...], duration: float, max_rate_per_second: float,
            *, aligned: bool,
    ) -> tuple[tuple[RequestSpec, ...], dict[str, Any]]:
        """Build a feasible, rate-limited schedule before any request executes.

        Raw scenario offsets are retained whenever their forward rate-limited
        schedule fits. If a dense cluster would overflow a canonical window,
        the cluster is projected across the available interval with its order
        and relative shape preserved. Every adjacent start still has at least
        the configured rate interval, so this never creates a same-deadline
        burst.
        """
        interval = 1.0 / max_rate_per_second
        metadata: dict[str, Any] = {
            "canonical_window_seconds": int(CANONICAL_WINDOW_SECONDS),
            "boundary_margin_seconds": WINDOW_BOUNDARY_MARGIN_SECONDS if aligned else 0.0,
            "rate_interval_seconds": interval,
            "rate_limit_mode": "authoritative_prepared_schedule",
            "runtime_boundary_mode": "canonical_window_end_only",
            "adjusted_request_count": 0,
            "projected_window_count": 0,
        }
        if not aligned:
            return requests, metadata

        window_count = int(duration // CANONICAL_WINDOW_SECONDS)
        grouped: dict[int, list[RequestSpec]] = {index: [] for index in range(window_count)}
        for request in requests:
            window_index = int(request.scheduled_offset_seconds // CANONICAL_WINDOW_SECONDS)
            if window_index not in grouped:
                raise SchedulerTimingError(
                    "scenario contains a request outside the canonical windows",
                    {
                        "reason": "planned_offset_outside_canonical_windows",
                        "sequence": request.sequence,
                        "planned_offset_seconds": request.scheduled_offset_seconds,
                        "duration_seconds": duration,
                        "canonical_window_seconds": CANONICAL_WINDOW_SECONDS,
                    },
                )
            grouped[window_index].append(request)
        missing = [index for index, values in grouped.items() if not values]
        if missing:
            raise ValueError(
                "Scenario does not populate every canonical window: "
                + ", ".join(str(index) for index in missing)
            )

        replacements: dict[int, RequestSpec] = {}
        for window_index, values in grouped.items():
            ordered = sorted(values, key=lambda request: (request.scheduled_offset_seconds,
                                                           request.sequence))
            window_start = window_index * CANONICAL_WINDOW_SECONDS
            window_end = min(duration, window_start + CANONICAL_WINDOW_SECONDS)
            safe_end = window_end - WINDOW_BOUNDARY_MARGIN_SECONDS
            planning_end = math.nextafter(safe_end, -math.inf)
            capacity = planning_end - window_start - (len(ordered) - 1) * interval
            if capacity < -1e-9:
                raise SchedulerTimingError(
                    f"window {window_index} has {len(ordered)} requests but no feasible schedule",
                    {
                        "reason": "canonical_window_rate_capacity_exceeded",
                        "canonical_window_index": window_index,
                        "request_count": len(ordered),
                        "canonical_window_start_seconds": window_start,
                        "canonical_window_end_seconds": window_end,
                        "planning_boundary_margin_seconds": WINDOW_BOUNDARY_MARGIN_SECONDS,
                        "available_planning_seconds": planning_end - window_start,
                        "rate_interval_seconds": interval,
                        "rate_limit_mode": "authoritative_prepared_schedule",
                    },
                )

            forward: list[float] = []
            for request in ordered:
                candidate = request.scheduled_offset_seconds
                if forward:
                    candidate = max(candidate, forward[-1] + interval)
                forward.append(candidate)

            if forward[-1] <= planning_end:
                effective_offsets = forward
            else:
                raw_first = ordered[0].scheduled_offset_seconds
                raw_span = ordered[-1].scheduled_offset_seconds - raw_first
                scale = min(1.0, capacity / raw_span) if raw_span > 1e-12 else 0.0
                effective_offsets = [
                    window_start + position * interval
                    + (request.scheduled_offset_seconds - raw_first) * scale
                    for position, request in enumerate(ordered)
                ]
                metadata["projected_window_count"] += 1

            for request, offset in zip(ordered, effective_offsets, strict=True):
                if abs(offset - request.scheduled_offset_seconds) > 1e-9:
                    metadata["adjusted_request_count"] += 1
                replacements[request.sequence] = RequestSpec(
                    sequence=request.sequence,
                    scheduled_offset_seconds=offset,
                    method=request.method,
                    path=request.path,
                    body=request.body,
                    content_type=request.content_type,
                )

        return tuple(sorted(
            replacements.values(),
            key=lambda request: (request.scheduled_offset_seconds, request.sequence),
        )), metadata

    @staticmethod
    def _bounded_due_offset(
            spec: RequestSpec, due_offset: float, duration: float,
            *, schedule_start_mono: float | None = None,
            started_mono: float | None = None,
            previous_dispatch_mono: float | None = None,
    ) -> float:
        """Validate a due offset against the true canonical window boundary.

        Planning margins belong to `_prepare_schedule`; this method deliberately
        does not apply them a second time at runtime.
        """
        if (schedule_start_mono is not None and started_mono is not None
                and schedule_start_mono + duration <= started_mono):
            # This is only reachable for a caller that supplies an already
            # expired synthetic schedule (for example, a deterministic unit
            # test). Normal aligned collection starts at the next UTC minute.
            return due_offset
        window_index = int(spec.scheduled_offset_seconds // CANONICAL_WINDOW_SECONDS)
        window_start = window_index * CANONICAL_WINDOW_SECONDS
        window_end = min(duration, window_start + CANONICAL_WINDOW_SECONDS)
        if window_end <= window_start or due_offset >= window_end:
            raise SchedulerTimingError(
                "request cannot be scheduled within its canonical window",
                {
                    "reason": "authoritative_due_offset_outside_canonical_window",
                    "sequence": spec.sequence,
                    "planned_offset_seconds": spec.scheduled_offset_seconds,
                    "adjusted_offset_seconds": due_offset,
                    "current_monotonic": None,
                    "schedule_start_monotonic": schedule_start_mono,
                    "started_monotonic": started_mono,
                    "previous_dispatch_monotonic": previous_dispatch_mono,
                    "rate_limit_deadline_monotonic": None,
                    "canonical_window_index": window_index,
                    "canonical_window_start_seconds": window_start,
                    "canonical_window_end_seconds": window_end,
                    "planning_boundary_margin_seconds": WINDOW_BOUNDARY_MARGIN_SECONDS,
                    "rate_limit_mode": "authoritative_prepared_schedule",
                },
            )
        return due_offset

    @staticmethod
    def _finalization_deadline(schedule_start_mono: float, duration: float) -> float:
        return schedule_start_mono + duration + WINDOW_FINALIZATION_GRACE_SECONDS

    def _alignment_metadata(self, planned_start: datetime) -> dict[str, Any]:
        if not self.configuration.align_window:
            return {"enabled": False, "window_start_utc": None, "window_end_utc": None}
        window_end = planned_start + timedelta(seconds=CANONICAL_WINDOW_SECONDS)
        window_count = int(self.configuration.limits.duration_seconds // CANONICAL_WINDOW_SECONDS)
        return {
            "enabled": True,
            "window_duration_seconds": int(CANONICAL_WINDOW_SECONDS),
            "window_start_utc": utc_string(planned_start),
            "window_end_utc": utc_string(window_end),
            "window_count": window_count,
            "windows": [
                {
                    "index": index,
                    "window_start_utc": utc_string(
                        planned_start + timedelta(seconds=index * CANONICAL_WINDOW_SECONDS)
                    ),
                    "window_end_utc": utc_string(
                        planned_start + timedelta(seconds=(index + 1) * CANONICAL_WINDOW_SECONDS)
                    ),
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
