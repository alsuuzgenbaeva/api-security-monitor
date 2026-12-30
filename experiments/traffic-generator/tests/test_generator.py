from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import Future
from unittest import mock
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

GENERATOR_ROOT = Path(__file__).resolve().parents[1]
if str(GENERATOR_ROOT) not in sys.path:
    sys.path.insert(0, str(GENERATOR_ROOT))

from traffic_generator.client import HttpClient, HttpResponse
from traffic_generator.models import Credentials, ExecutionLimits, RequestSpec, ScenarioPlan
from traffic_generator.runner import (
    DispatchTimingError, RunConfiguration, SchedulerTimingError, TrafficRunner,
)
from traffic_generator.scenarios import build_scenario, scenario_ids
from traffic_generator.target import LocalTarget, TargetSecurityError
from traffic_generator.timing import (
    CANONICAL_WINDOW_SECONDS,
    WINDOW_BOUNDARY_MARGIN_SECONDS,
    WINDOW_FINALIZATION_GRACE_SECONDS,
)


class LocalTestHandler(http.server.BaseHTTPRequestHandler):
    login_attempts = 0
    protected_requests = 0
    forbidden_requests = 0
    csrf_token = "test-token"

    def log_message(self, _format, *_args):
        return

    def _send(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None):
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/test":
            self._send(200, b"ok")
        elif self.path == "/slow":
            time.sleep(0.05)
            self._send(200, b"slow")
        elif self.path == "/protected":
            type(self).protected_requests += 1
            if "session=ok" not in self.headers.get("Cookie", ""):
                self._send(302, headers={"Location": "/login"})
            else:
                self._send(200, b"protected")
        elif self.path == "/login":
            self._send(200, (
                f'<form><input name="_csrf" type="hidden" value="{type(self).csrf_token}"></form>'
            ).encode())
        elif self.path == "/external":
            self._send(302, headers={"Location": "http://example.com/outside"})
        else:
            self._send(404, b"missing")

    def do_HEAD(self):
        if self.path == "/api/test":
            self._send(200)
        else:
            self._send(404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode()
        if self.path == "/login":
            type(self).login_attempts += 1
            form = parse_qs(body)
            if (form.get("username") == ["admin"] and form.get("password") == ["secret"]
                    and form.get("_csrf") == [type(self).csrf_token]):
                type(self).csrf_token = "rotated-after-login"
                self._send(302, headers={"Set-Cookie": "session=ok; Path=/", "Location": "/protected"})
            else:
                self._send(403)
        elif self.path == "/forbidden" and "session=ok" in self.headers.get("Cookie", ""):
            type(self).forbidden_requests += 1
            self._send(403)
        elif self.path == "/protected" and "session=ok" in self.headers.get("Cookie", ""):
            if self.headers.get("X-CSRF-TOKEN") == type(self).csrf_token:
                self._send(200, b"posted")
            else:
                self._send(403)
        else:
            self._send(404)


class LocalServer:
    def __enter__(self):
        LocalTestHandler.login_attempts = 0
        LocalTestHandler.protected_requests = 0
        LocalTestHandler.forbidden_requests = 0
        LocalTestHandler.csrf_token = "test-token"
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), LocalTestHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return f"http://127.0.0.1:{self.server.server_port}"

    def __exit__(self, *_args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class GeneratorTests(unittest.TestCase):
    def test_controlled_clock_executes_full_600_second_schedule_with_dispatch_delay(self):
        class ControlledClock:
            def __init__(self):
                self.value = 10_000.0
                self.base = datetime(2026, 12, 29, 0, 0, tzinfo=timezone.utc)
                self.start = self.value
                self.lock = threading.Lock()

            def monotonic(self):
                with self.lock:
                    return self.value

            def utc_now(self):
                with self.lock:
                    return self.base + timedelta(seconds=self.value - self.start)

            def wait(self, stop_event, seconds):
                if stop_event.is_set():
                    return True
                with self.lock:
                    self.value = max(self.value, self.value + max(0.0, seconds))
                return stop_event.is_set()

            def advance(self, seconds):
                with self.lock:
                    self.value += seconds

        class DelayedClient:
            def __init__(self, target, _timeout, _credentials, clock):
                self.target = target
                self.clock = clock
                self.last_request_started_at_utc = None
                self.authentication_request_count = 0

            def request(self, spec):
                self.last_request_started_at_utc = self.clock.utc_now()
                self.clock.advance(0.012)
                return HttpResponse(200, self.target.url_for(spec.path))

            def close(self):
                return None

        clock = ControlledClock()
        requests = tuple(
            RequestSpec(index * 10 + sequence, window * 60 + sequence * 0.05,
                        "GET", "/api/test")
            for window in range(10)
            for sequence in range(1, 11)
            for index in [window]
        )
        plan = ScenarioPlan(
            scenario_id="controlled-full-plan",
            ground_truth_label="normal",
            behavior_class="timing_regression",
            seed=1,
            duration_seconds=600.0,
            target_rate_per_second=20.0,
            requests=requests,
        )
        limits = ExecutionLimits(600.0, len(requests), 1, 20.0, 1.0)
        with LocalServer() as origin, tempfile.TemporaryDirectory() as directory:
            runner = TrafficRunner(
                RunConfiguration(origin, limits, Path(directory), align_window=True),
                clock=clock,
                client_factory=lambda target, timeout, credentials: DelayedClient(
                    target, timeout, credentials, clock
                ),
            )
            runner._planned_start = lambda: clock.base
            metadata = runner.run(plan, run_id="controlled-full-plan")

        self.assertEqual(metadata["completion_status"], "completed")
        self.assertEqual(metadata["actual_request_count"], 100)
        self.assertEqual(metadata["scheduler"]["rate_limit_mode"],
                         "authoritative_prepared_schedule")
        for request in metadata["requests"]:
            actual_offset = (
                datetime.fromisoformat(request["started_at_utc"].replace("Z", "+00:00"))
                - clock.base
            ).total_seconds()
            self.assertGreaterEqual(actual_offset, request["scheduled_offset_seconds"] - 1e-9)
            self.assertLess(actual_offset, (int(request["scheduled_offset_seconds"] // 60) + 1) * 60)

    def test_exact_attempt03_schedules_pass_runner_submission_path(self):
        class RecordingExecutor:
            def __init__(self, *_args, **_kwargs):
                self.futures = []
                self.submitted = []

            def submit(self, *_args, **_kwargs):
                future = Future()
                future.set_result(None)
                self.futures.append(future)
                return future

            def shutdown(self, **_kwargs):
                return None

        for scenario_id, seed in (
            ("legitimate_high_frequency", 23261249),
            ("combined_behavioral_anomalies", 23261252),
        ):
            with self.subTest(scenario_id=scenario_id):
                plan = build_scenario(scenario_id, seed=seed, duration_seconds=600)
                limits = ExecutionLimits(600.0, len(plan.requests), 1, 20.0, 1.0)
                with LocalServer() as origin, tempfile.TemporaryDirectory() as directory:
                    runner = TrafficRunner(
                        RunConfiguration(origin, limits, Path(directory), align_window=True)
                    )
                    runner._planned_start = lambda: datetime.now(timezone.utc)
                    runner._warm_executor = lambda *_args, **_kwargs: None
                    runner._wait_until = lambda *_args, **_kwargs: True
                    with mock.patch(
                            "traffic_generator.runner.ThreadPoolExecutor", RecordingExecutor):
                        metadata = runner.run(plan, run_id=f"repro-{seed}")
                    self.assertEqual(metadata["launched_request_count"], len(plan.requests))
                    self.assertEqual(metadata["scheduler"]["rate_limit_mode"],
                                     "authoritative_prepared_schedule")
    def test_aligned_schedule_anchor_preserves_final_canonical_window(self):
        planned = datetime(2026, 12, 29, 0, 0, tzinfo=timezone.utc)
        wall_now = planned + timedelta(milliseconds=12)
        anchor = TrafficRunner._schedule_anchor(planned, wall_now, 100.0)
        self.assertAlmostEqual(anchor, 99.988, places=6)
        self.assertLess(anchor + 599.999, 700.0)

    def test_all_required_scenarios_are_available(self):
        self.assertEqual({
            "normal", "legitimate_high_frequency", "benign_burst", "varied_endpoints_methods",
            "occasional_benign_errors", "excessive_request_activity", "endpoint_diversity",
            "abnormal_error_rate", "combined_behavioral_anomalies",
        }, set(scenario_ids()))

    def test_same_seed_produces_identical_plan_and_different_seed_changes_it(self):
        first = build_scenario("combined_behavioral_anomalies", seed=42, duration_seconds=10, request_count=20)
        second = build_scenario("combined_behavioral_anomalies", seed=42, duration_seconds=10, request_count=20)
        third = build_scenario("combined_behavioral_anomalies", seed=43, duration_seconds=10, request_count=20)
        self.assertEqual(first, second)
        self.assertNotEqual(first.requests, third.requests)
        self.assertEqual(first.ground_truth_label, "anomalous")

    def test_aligned_burst_scenarios_cover_every_canonical_window(self):
        for scenario_id in ("benign_burst", "combined_behavioral_anomalies"):
            with self.subTest(scenario_id=scenario_id):
                plan = build_scenario(scenario_id, seed=20261228,
                                      duration_seconds=300, request_count=300)
                counts = [
                    sum(index * 60 <= request.scheduled_offset_seconds < (index + 1) * 60
                        for request in plan.requests)
                    for index in range(5)
                ]
                self.assertTrue(all(count > 0 for count in counts), counts)

    def test_aligned_offsets_leave_a_boundary_margin(self):
        plan = build_scenario(
            "legitimate_high_frequency", seed=20261249,
            duration_seconds=600, request_count=1500,
        )
        self.assertLessEqual(
            max(request.scheduled_offset_seconds for request in plan.requests),
            600 - WINDOW_BOUNDARY_MARGIN_SECONDS,
        )
        for index in range(10):
            window_requests = [
                request for request in plan.requests
                if index * CANONICAL_WINDOW_SECONDS <= request.scheduled_offset_seconds
                < (index + 1) * CANONICAL_WINDOW_SECONDS
            ]
            self.assertTrue(window_requests, index)
            self.assertLessEqual(
                max(request.scheduled_offset_seconds for request in window_requests),
                (index + 1) * CANONICAL_WINDOW_SECONDS - WINDOW_BOUNDARY_MARGIN_SECONDS,
            )

    def test_scheduler_rejects_delay_that_would_cross_a_canonical_boundary(self):
        request = RequestSpec(1, 59.0, "GET", "/api/test")
        self.assertEqual(
            TrafficRunner._bounded_due_offset(request, 58.9, 120.0), 58.9
        )
        with self.assertRaises(SchedulerTimingError) as raised:
            TrafficRunner._bounded_due_offset(request, 60.0, 120.0)
        self.assertEqual(raised.exception.details["canonical_window_index"], 0)
        self.assertEqual(raised.exception.details["adjusted_offset_seconds"], 60.0)
        self.assertEqual(raised.exception.details["rate_limit_mode"],
                         "authoritative_prepared_schedule")
        planned = datetime(2026, 12, 29, 0, 0, tzinfo=timezone.utc)
        with self.assertRaises(DispatchTimingError):
            TrafficRunner._validate_dispatch_timestamp(
                request, planned + timedelta(seconds=60), planned, 120.0
            )

    def test_failed_replacement_seed_is_projected_before_execution(self):
        for scenario_id, seed in (
            ("legitimate_high_frequency", 22261249),
            ("combined_behavioral_anomalies", 22261252),
        ):
            with self.subTest(scenario_id=scenario_id):
                plan = build_scenario(scenario_id, seed=seed, duration_seconds=600)
                scheduled, scheduler = TrafficRunner._prepare_schedule(
                    plan.requests, 600.0, 20.0, aligned=True
                )
                self.assertEqual(len(scheduled), len(plan.requests))
                self.assertGreaterEqual(scheduler["projected_window_count"], 1)
                self.assertGreater(scheduler["adjusted_request_count"], 0)
                for index in range(10):
                    offsets = sorted(
                        request.scheduled_offset_seconds for request in scheduled
                        if index * CANONICAL_WINDOW_SECONDS
                        <= request.scheduled_offset_seconds
                        < (index + 1) * CANONICAL_WINDOW_SECONDS
                    )
                    self.assertTrue(offsets, index)
                    self.assertLessEqual(
                        offsets[-1],
                        (index + 1) * CANONICAL_WINDOW_SECONDS
                        - WINDOW_BOUNDARY_MARGIN_SECONDS,
                    )
                    self.assertTrue(all(
                        right - left >= (1.0 / 20.0) - 1e-9
                        for left, right in zip(offsets, offsets[1:])
                    ))

    def test_rate_limited_projection_does_not_clamp_requests_to_one_deadline(self):
        requests = tuple(
            RequestSpec(index, 58.8 + index * 0.001, "GET", "/api/test")
            for index in range(1, 5)
        ) + (RequestSpec(5, 60.0, "GET", "/api/test"),)
        scheduled, scheduler = TrafficRunner._prepare_schedule(
            requests, 120.0, 1.0, aligned=True
        )
        offsets = [request.scheduled_offset_seconds for request in scheduled[:4]]
        self.assertEqual(scheduler["projected_window_count"], 1)
        self.assertEqual(len(set(offsets)), len(offsets))
        self.assertTrue(all(right - left >= 1.0 - 1e-9
                            for left, right in zip(offsets, offsets[1:])))

    def test_aligned_runner_waits_until_final_window_is_finalized(self):
        self.assertEqual(
            TrafficRunner._finalization_deadline(100.0, 600.0),
            100.0 + 600.0 + WINDOW_FINALIZATION_GRACE_SECONDS,
        )
        with LocalServer() as origin, tempfile.TemporaryDirectory() as directory:
            plan = ScenarioPlan(
                scenario_id="finalization-regression",
                ground_truth_label="normal",
                behavior_class="timing_regression",
                seed=1,
                duration_seconds=60.0,
                target_rate_per_second=1.0,
                requests=(RequestSpec(1, 0.0, "GET", "/api/test"),),
            )
            limits = ExecutionLimits(60.0, 1, 1, 10.0, 1.0)
            runner = TrafficRunner(
                RunConfiguration(origin, limits, Path(directory), align_window=True)
            )
            runner._planned_start = lambda: datetime.now(timezone.utc)
            waits = []

            def record_wait(due, _stop, deadline):
                waits.append((due, deadline))
                return True

            runner._wait_until = record_wait
            metadata = runner.run(plan, run_id="run-finalization")
            self.assertEqual(metadata["completion_status"], "completed")
            self.assertGreaterEqual(len(waits), 2)
            self.assertAlmostEqual(waits[-1][1] - waits[-1][0], 0.1, places=6)

    def test_scenarios_use_request_logging_paths(self):
        excluded_paths = {
            "/error", "/favicon.ico", "/login", "/logout", "/monitoring", "/monitoring/",
            "/monitoring/index.html", "/api/monitoring/summary", "/api/monitoring/requests",
            "/api/monitoring/events",
        }
        for scenario_id in scenario_ids():
            plan = build_scenario(scenario_id, seed=42, duration_seconds=10, request_count=32)
            for request in plan.requests:
                with self.subTest(scenario_id=scenario_id, path=request.path):
                    self.assertNotIn(urlsplit(request.path).path, excluded_paths)

    def test_slow_in_flight_request_is_drained_after_scheduling_deadline(self):
        with LocalServer() as origin, tempfile.TemporaryDirectory() as directory:
            plan = ScenarioPlan(
                scenario_id="slow-regression",
                ground_truth_label="normal",
                behavior_class="timing_regression",
                seed=1,
                duration_seconds=0.02,
                target_rate_per_second=100.0,
                requests=(
                    RequestSpec(1, 0.0, "GET", "/slow"),
                    RequestSpec(2, 0.001, "GET", "/api/test"),
                ),
            )
            limits = ExecutionLimits(0.02, 2, 1, 1_000, 0.5)
            metadata = TrafficRunner(RunConfiguration(origin, limits, Path(directory))).run(
                plan, run_id="run-drain"
            )

            self.assertEqual(metadata["completion_status"], "completed")
            self.assertEqual(metadata["launched_request_count"], 2)
            self.assertEqual(metadata["completed_request_count"], 2)
            self.assertEqual(metadata["in_flight_request_count"], 0)

    def test_aligned_run_supports_consecutive_feature_windows(self):
        with LocalServer() as origin, tempfile.TemporaryDirectory() as directory:
            plan = ScenarioPlan(
                scenario_id="multi-window-regression",
                ground_truth_label="normal",
                behavior_class="ordinary_usage",
                seed=1,
                duration_seconds=120.0,
                target_rate_per_second=1.0,
                requests=(
                    RequestSpec(1, 0.0, "GET", "/api/test"),
                    RequestSpec(2, 60.0, "GET", "/api/test"),
                ),
            )
            limits = ExecutionLimits(120.0, 2, 1, 10.0, 1.0)
            runner = TrafficRunner(
                RunConfiguration(origin, limits, Path(directory), align_window=True)
            )
            window_start = datetime(2026, 1, 1, tzinfo=timezone.utc)
            runner._planned_start = lambda: window_start
            metadata = runner.run(plan, run_id="run-multi-window")

            alignment = metadata["alignment"]
            self.assertEqual(metadata["completion_status"], "completed")
            self.assertEqual(alignment["window_count"], 2)
            self.assertEqual(
                [window["window_start_utc"] for window in alignment["windows"]],
                ["2026-01-01T00:00:00Z", "2026-01-01T00:01:00Z"],
            )
            self.assertEqual(
                [window["window_end_utc"] for window in alignment["windows"]],
                ["2026-01-01T00:01:00Z", "2026-01-01T00:02:00Z"],
            )

    def test_local_target_rejects_external_origins_and_paths(self):
        for target in ("https://example.com", "file:///tmp/app", "http://user:pass@127.0.0.1:8080"):
            with self.subTest(target=target):
                with self.assertRaises(TargetSecurityError):
                    LocalTarget(target)
        with self.assertRaises(TargetSecurityError):
            LocalTarget("http://127.0.0.1:8080").url_for("/../outside")

    def test_resource_limits_are_finite_and_bounded(self):
        with self.assertRaises(ValueError):
            ExecutionLimits(0, 1, 1, 1, 1)
        with self.assertRaises(ValueError):
            ExecutionLimits(1, 100_001, 1, 1, 1)
        with self.assertRaises(ValueError):
            ExecutionLimits(1, 1, 65, 1, 1)
        with self.assertRaises(ValueError):
            ExecutionLimits(1, 1, 1, 1_001, 1)
        with self.assertRaises(ValueError):
            ExecutionLimits(1, 1, 1, 1, 61)

    def test_real_http_request_captures_status_without_body_metadata(self):
        with LocalServer() as origin, tempfile.TemporaryDirectory() as directory:
            plan = build_scenario("normal", seed=5, duration_seconds=0.1, request_count=2)
            limits = ExecutionLimits(0.1, 2, 1, 1_000, 1)
            metadata = TrafficRunner(RunConfiguration(origin, limits, Path(directory))).run(plan, run_id="run-http")
            self.assertEqual(metadata["completion_status"], "completed")
            self.assertEqual(metadata["actual_request_count"], 2)
            self.assertEqual(metadata["counts"]["http_2xx"], 2)
            text = (Path(directory) / "run-http" / "run-metadata.json").read_text()
            self.assertNotIn("ok", text)
            self.assertNotIn("password", text.lower())
            self.assertIn("ground_truth_source", json.loads(text))

    def test_form_login_and_csrf_are_used_for_protected_http_requests(self):
        with LocalServer() as origin:
            client = HttpClient(LocalTarget(origin), 1, Credentials("admin", "secret"))
            response = client.request(RequestSpec(1, 0, "GET", "/protected"))
            self.assertEqual(response.status, 200)
            self.assertGreaterEqual(LocalTestHandler.login_attempts, 1)
            posted = client.request(RequestSpec(2, 0, "POST", "/protected", b"{}", "application/json"))
            self.assertEqual(posted.status, 200)
            client.close()

    def test_successful_login_refreshes_rotated_csrf_token_for_post(self):
        with LocalServer() as origin:
            client = HttpClient(LocalTarget(origin), 1, Credentials("admin", "secret"))
            response = client.request(RequestSpec(1, 0, "POST", "/protected", b"{}", "application/json"))
            self.assertEqual(response.status, 200)
            self.assertEqual(client._csrf_token, "rotated-after-login")
            self.assertEqual(LocalTestHandler.login_attempts, 1)
            client.close()

    def test_legitimate_forbidden_response_is_not_retried_or_duplicated(self):
        with LocalServer() as origin:
            client = HttpClient(LocalTarget(origin), 1, Credentials("admin", "secret"))
            response = client.request(RequestSpec(1, 0, "POST", "/forbidden", b"{}", "application/json"))
            self.assertEqual(response.status, 403)
            self.assertEqual(LocalTestHandler.forbidden_requests, 1)
            self.assertEqual(LocalTestHandler.login_attempts, 1)
            client.close()

    def test_external_redirect_is_rejected(self):
        with LocalServer() as origin:
            client = HttpClient(LocalTarget(origin), 1)
            with self.assertRaises(TargetSecurityError):
                client.request(RequestSpec(1, 0, "GET", "/external"))

    def test_interruption_is_recorded_and_writes_metadata(self):
        with LocalServer() as origin, tempfile.TemporaryDirectory() as directory:
            plan = build_scenario("normal", seed=5, duration_seconds=1, request_count=1)
            limits = ExecutionLimits(1, 1, 1, 100, 1)
            runner = TrafficRunner(RunConfiguration(origin, limits, Path(directory)))
            original_wait = runner._wait_until

            def interrupt(*_args, **_kwargs):
                raise KeyboardInterrupt

            runner._wait_until = interrupt
            metadata = runner.run(plan, run_id="run-interrupted")
            self.assertEqual(metadata["completion_status"], "interrupted")
            self.assertEqual(metadata["actual_request_count"], 0)
            self.assertTrue((Path(directory) / "run-interrupted" / "run-metadata.json").exists())
            runner._wait_until = original_wait


if __name__ == "__main__":
    unittest.main()
