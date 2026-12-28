from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from .models import Credentials, ExecutionLimits
from .runner import RunConfiguration, TrafficRunner
from .scenarios import DEFAULT_DURATION_SECONDS, build_scenario, scenario_ids


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate controlled, application-native HTTP traffic on a local loopback app."
    )
    parser.add_argument("--target", default="http://127.0.0.1:8080", help="Local application origin")
    parser.add_argument("--scenario", choices=scenario_ids(), required=True)
    parser.add_argument("--seed", type=int, default=20261228)
    parser.add_argument("--duration-seconds", type=float, default=DEFAULT_DURATION_SECONDS)
    parser.add_argument("--request-count", type=int)
    parser.add_argument("--rate-per-second", type=float)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--max-rate-per-second", type=float, default=20.0)
    parser.add_argument("--timeout-seconds", type=float, default=5.0)
    parser.add_argument("--run-group-id")
    parser.add_argument("--output", type=Path,
                        default=Path(__file__).resolve().parents[1] / "artifacts")
    parser.add_argument("--align-window", action="store_true",
                        help="Start at the next UTC minute and record consecutive canonical 60-second feature windows")
    parser.add_argument("--profile", help="Application profile used for this run (metadata only)")
    parser.add_argument("--username-env", default="TRAFFIC_ADMIN_USERNAME")
    parser.add_argument("--password-env", default="TRAFFIC_ADMIN_PASSWORD")
    parser.add_argument("--prompt-for-credentials", action="store_true",
                        help="Prompt securely when credentials are needed and absent from the environment")
    return parser


def _credentials(args: argparse.Namespace) -> Credentials | None:
    username = os.environ.get(args.username_env)
    password = os.environ.get(args.password_env)
    if username and password:
        return Credentials(username, password)
    if not args.prompt_for_credentials:
        return None
    username = username or input(f"Administrator username [{args.username_env}]: ").strip()
    password = password or getpass.getpass(f"Administrator password [{args.password_env}]: ")
    return Credentials(username, password)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        limits = ExecutionLimits(
            duration_seconds=args.duration_seconds,
            request_count=args.request_count or ExecutionLimits.MAX_REQUEST_COUNT,
            concurrency=args.concurrency,
            max_rate_per_second=args.max_rate_per_second,
            timeout_seconds=args.timeout_seconds,
        )
        plan = build_scenario(
            args.scenario,
            seed=args.seed,
            duration_seconds=args.duration_seconds,
            request_count=args.request_count,
            rate_per_second=args.rate_per_second,
        )
        if len(plan.requests) > limits.request_count:
            raise ValueError("Planned request count exceeds --request-count resource limit")
        runner = TrafficRunner(
            RunConfiguration(
                target_url=args.target,
                limits=limits,
                output_directory=args.output,
                run_group_id=args.run_group_id,
                align_window=args.align_window,
                application_profile=args.profile,
            ),
            credentials=_credentials(args),
        )
        metadata = runner.run(plan)
        print(f"run_id={metadata['run_id']}")
        print(f"scenario={metadata['scenario_id']} label={metadata['ground_truth_label']}")
        print(f"status={metadata['completion_status']} requests={metadata['actual_request_count']}")
        print(f"metadata={args.output / metadata['run_id'] / 'run-metadata.json'}")
        return 0 if metadata["completion_status"] == "completed" else 2
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"traffic-generator: {exc}", file=sys.stderr)
        return 2
