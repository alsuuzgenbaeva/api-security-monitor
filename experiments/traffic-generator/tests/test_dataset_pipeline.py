from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from experiments.dataset_collection.pipeline import (
    FEATURE_SCHEMA_ID,
    ensure_loopback_target,
    pilot_runs,
    replacement_runs,
    smoke_runs,
    collect_pilot,
    validate_generator_metadata,
)


class DatasetPipelineTests(unittest.TestCase):
    def test_pilot_has_independent_run_groups_and_sixty_windows(self) -> None:
        runs = pilot_runs()
        self.assertEqual(12, len(runs))
        self.assertEqual(12, len({run.run_group_id for run in runs}))
        self.assertEqual(60, len(runs) * 300 // 60)

    def test_smoke_has_one_normal_and_one_anomalous_independent_run(self) -> None:
        runs = smoke_runs()
        self.assertEqual(("normal", "abnormal_error_rate"), tuple(run.scenario_id for run in runs))
        self.assertEqual(2, len({run.run_group_id for run in runs}))
        self.assertEqual(2, len(runs))

    def test_replacement_runs_select_only_named_scenarios(self) -> None:
        runs = replacement_runs(("benign_burst", "varied_endpoints_methods", "combined_behavioral_anomalies"))
        self.assertEqual(
            ("benign_burst", "varied_endpoints_methods", "combined_behavioral_anomalies"),
            tuple(run.scenario_id for run in runs),
        )
        self.assertEqual(3, len({run.run_group_id for run in runs}))

    def test_replacement_runs_accept_explicit_distinct_ids_and_seeds(self) -> None:
        runs = replacement_runs(
            ("normal", "abnormal_error_rate"),
            run_group_ids=("replacement-a", "replacement-b"),
            run_seeds=(9001, 9002),
        )
        self.assertEqual(("replacement-a", "replacement-b"), tuple(run.run_group_id for run in runs))
        self.assertEqual((9001, 9002), tuple(run.seed for run in runs))

    def test_only_loopback_origin_is_accepted(self) -> None:
        ensure_loopback_target("http://127.0.0.1:18080")
        with self.assertRaises(ValueError):
            ensure_loopback_target("http://127.0.0.1:18080/api/test")
        with self.assertRaises(ValueError):
            ensure_loopback_target("http://example.test:18080")

    def test_incomplete_run_cannot_be_exported(self) -> None:
        start = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)
        metadata = {
            "schema_version": "traffic-generator/1.0.0",
            "run_id": "run-1",
            "run_group_id": "group-1",
            "scenario_id": "normal",
            "ground_truth_label": "normal",
            "ground_truth_source": "scenario_configuration",
            "target": {"origin": "http://127.0.0.1:18080", "loopback_only": True},
            "alignment": {
                "enabled": True,
                "feature_schema": FEATURE_SCHEMA_ID,
                "windows": [
                    {"index": 0, "window_start_utc": "2026-12-28T10:00:00Z",
                     "window_end_utc": "2026-12-28T10:01:00Z"},
                ],
            },
            "limits": {"duration_seconds": 60},
            "planned_request_count": 1,
            "actual_request_count": 1,
            "completed_request_count": 1,
            "launched_request_count": 1,
            "in_flight_request_count": 0,
            "abandoned_request_count": 0,
            "unscheduled_request_count": 0,
            "completion_status": "interrupted",
            "counts": {"executed": 1},
            "requests": [{
                "sequence": 1,
                "started_at_utc": start.isoformat().replace("+00:00", "Z"),
                "completed_at_utc": (start + timedelta(seconds=1)).isoformat().replace("+00:00", "Z"),
                "status": 200,
                "outcome": "http_2xx",
            }],
        }
        with self.assertRaises(ValueError):
            validate_generator_metadata(metadata, expected_run_id="run-1")

    def test_collection_continues_independent_groups_after_one_runtime_failure(self) -> None:
        calls = []

        class FakeRunner:
            def __init__(self, configuration, credentials=None):
                self.configuration = configuration

            def run(self, _plan):
                calls.append(self.configuration.run_group_id)
                if self.configuration.run_group_id == "group-a":
                    raise ValueError("synthetic scheduling failure")
                return {"run_group_id": self.configuration.run_group_id}

        with tempfile.TemporaryDirectory() as directory:
            with patch("experiments.dataset_collection.pipeline.TrafficRunner", FakeRunner), \
                    patch("experiments.dataset_collection.pipeline.validate_generator_metadata"):
                results = collect_pilot(
                    target="http://127.0.0.1:18080",
                    output=Path(directory),
                    duration_seconds=60,
                    runs=2,
                    replacement_scenarios=("normal", "abnormal_error_rate"),
                    replacement_run_group_ids=("group-a", "group-b"),
                    replacement_seeds=(9001, 9002),
                )
            self.assertEqual(["group-a", "group-b"], calls)
            self.assertEqual(["group-b"], [item["run_group_id"] for item in results])
            failures = json.loads((Path(directory) / "collection-failures.json").read_text())
            self.assertEqual(["group-a"], [item["run_group_id"] for item in failures["failures"]])

    def test_workflow_preserves_failed_database_and_uses_explicit_artifact_row_keys(self) -> None:
        repository_root = Path(__file__).resolve().parents[2]
        workflow = (repository_root / "dataset_collection" / "run_pilot.ps1").read_text(encoding="utf-8")
        exporter = (repository_root.parent / "src/main/java/com/apisecurity/monitor/dataset"
                    / "DatasetExportCommand.java").read_text(encoding="utf-8")
        self.assertIn("$SmokeTest", workflow)
        self.assertIn("$ScenarioIds", workflow)
        self.assertIn("--scenario-id", workflow)
        self.assertIn("$workflowSucceeded", workflow)
        self.assertIn("Preserving temporary database", workflow)
        self.assertIn("jdbc:postgresql://127.0.0.1:5432/$databaseName", workflow)
        self.assertIn("SPRING_DATASOURCE_URL", workflow)
        self.assertIn("RedirectStandardOutput", workflow)
        self.assertIn("RedirectStandardError", workflow)
        self.assertIn("taskkill.exe /PID", workflow)
        self.assertIn("Restore-ExperimentalEnvironment", workflow)
        self.assertNotIn("jdbc:postgresql://localhost:5432/api_security_db", workflow)
        self.assertIn("dataset_row_index", exporter)
        self.assertIn("Refusing to overwrite existing dataset artifact", exporter)


if __name__ == "__main__":
    unittest.main()
