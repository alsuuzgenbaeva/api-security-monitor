from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

_REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
if str(_REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPOSITORY_ROOT))

from experiments.dataset_collection.pipeline import collect_pilot
from traffic_generator.models import Credentials


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect bounded loopback-only Phase 11.4 pilot metadata")
    parser.add_argument("--target", default="http://127.0.0.1:8080")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--duration-seconds", type=float, default=300.0)
    parser.add_argument("--runs", type=int, default=12)
    parser.add_argument("--seed", type=int, default=20261228)
    parser.add_argument("--smoke-test", action="store_true",
                        help="Run exactly one normal and one anomalous 60-second experiment")
    parser.add_argument("--scenario-id", action="append", dest="scenario_ids",
                        help="Collect one targeted replacement scenario; repeat for each independent run")
    parser.add_argument("--run-group-id", action="append", dest="run_group_ids",
                        help="Use the supplied run-group identity for each selected scenario")
    parser.add_argument("--run-seed", action="append", dest="run_seeds", type=int,
                        help="Use the supplied seed for each selected scenario")
    parser.add_argument("--username-env", default="TRAFFIC_ADMIN_USERNAME")
    parser.add_argument("--password-env", default="TRAFFIC_ADMIN_PASSWORD")
    args = parser.parse_args()
    username = os.environ.get(args.username_env)
    password = os.environ.get(args.password_env)
    credentials = Credentials(username, password) if username and password else None
    results = collect_pilot(
        target=args.target,
        output=args.output,
        duration_seconds=args.duration_seconds,
        runs=args.runs,
        seed=args.seed,
        credentials=credentials,
        smoke_test=args.smoke_test,
        replacement_scenarios=tuple(args.scenario_ids or ()),
        replacement_run_group_ids=tuple(args.run_group_ids or ()),
        replacement_seeds=tuple(args.run_seeds or ()),
    )
    print(f"completed_runs={len(results)} windows={len(results) * int(args.duration_seconds // 60)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
