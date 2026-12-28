from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path

from experiments.dataset_collection.main_pipeline import (
    DATASET_SCHEMA_VERSION,
    FEATURE_SCHEMA_ID,
    build_collection_plan,
    consolidate_batches,
    new_checkpoint,
    pending_batch_ids,
    validate_checkpoint,
)
from experiments.dataset_collection.run_main_collection import _build_pilot_command


class MainCollectionTests(unittest.TestCase):
    def test_windows_pilot_command_binds_each_array_parameter_once(self):
        repository = Path.cwd()
        metadata = repository / "experiments" / "dataset collection Алсу" / "metadata"
        output = repository / "experiments" / "dataset collection Алсу" / "output"
        command = _build_pilot_command(
            repository=repository,
            metadata_path=metadata,
            output_path=output,
            target="http://127.0.0.1:18101",
            port=18101,
            duration_seconds=60,
            seed=21261229,
            scenario_ids=["normal", "abnormal_error_rate"],
            group_ids=["main-b01-g01", "main-b01-g02"],
        )
        self.assertEqual(command.count("-ScenarioIds"), 1)
        self.assertEqual(command[command.index("-ScenarioIds") + 1], "normal,abnormal_error_rate")
        self.assertEqual(command.count("-RunGroupIds"), 1)
        self.assertEqual(command[command.index("-RunGroupIds") + 1], "main-b01-g01,main-b01-g02")
        self.assertIn(str(metadata.relative_to(repository)), command)
        self.assertIn(str(output.relative_to(repository)), command)

    def test_plan_is_balanced_batched_and_seeded(self):
        plan = build_collection_plan(master_seed=20261229, source_commit="9a487c0")
        self.assertEqual(plan["target_valid_windows"], 600)
        self.assertEqual(len(plan["batches"]), 10)
        self.assertEqual(plan["class_distribution"], {"normal": 30, "anomalous": 30})
        self.assertEqual(
            set(plan["scenario_distribution"]),
            {
                "normal", "legitimate_high_frequency", "benign_burst",
                "varied_endpoints_methods", "occasional_benign_errors",
                "excessive_request_activity", "endpoint_diversity",
                "abnormal_error_rate", "combined_behavioral_anomalies",
            },
        )
        self.assertEqual(
            [len(batch["run_groups"]) for batch in plan["batches"]],
            [6] * 10,
        )
        self.assertTrue(all(batch["planned_windows"] == 60 for batch in plan["batches"]))
        self.assertEqual(
            len({run["seed"] for batch in plan["batches"] for run in batch["run_groups"]}), 60
        )
        for batch in plan["batches"]:
            self.assertEqual(
                {run["ground_truth_label"] for run in batch["run_groups"][:3]}, {"normal"}
            )
            self.assertEqual(
                {run["ground_truth_label"] for run in batch["run_groups"][3:]}, {"anomalous"}
            )

    def test_smoke_plan_has_same_orchestration_contract(self):
        plan = build_collection_plan(master_seed=7, source_commit="test", smoke_test=True)
        self.assertEqual(plan["target_valid_windows"], 2)
        self.assertEqual(plan["checkpoint_valid_windows"], 2)
        self.assertEqual(tuple(
            run["scenario_id"] for run in plan["batches"][0]["run_groups"]
        ), ("normal", "abnormal_error_rate"))

    def test_checkpoint_resumption_skips_completed_batches_and_rejects_duplicates(self):
        plan = build_collection_plan(master_seed=7, source_commit="test", smoke_test=True)
        checkpoint = new_checkpoint(plan)
        checkpoint["completed_batches"].append({
            "batch_id": "batch-01", "valid_windows": 2,
        })
        checkpoint["accepted_run_groups"] = ["main-b01-g01", "main-b01-g02"]
        checkpoint["valid_window_count"] = 2
        validate_checkpoint(checkpoint, plan)
        self.assertEqual(pending_batch_ids(plan, checkpoint), ())

        checkpoint["accepted_run_groups"].append("main-b01-g01")
        with self.assertRaises(ValueError):
            validate_checkpoint(checkpoint, plan)

    def test_consolidation_preserves_row_correspondence_and_feature_only_matrix(self):
        with tempfile.TemporaryDirectory() as directory:
            batch = Path(directory) / "batch-01"
            batch.mkdir()
            features = [f"feature_{index}" for index in range(12)]
            dataset_fields = ["dataset_row_index", "dataset_schema_version", "ground_truth_label", *features]
            with (batch / "dataset.csv").open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=dataset_fields)
                writer.writeheader()
                for index in range(1, 3):
                    writer.writerow({
                        "dataset_row_index": index,
                        "dataset_schema_version": DATASET_SCHEMA_VERSION,
                        "ground_truth_label": "normal",
                        **{feature: str(index) for feature in features},
                    })
            provenance_fields = [
                "dataset_row_index", "dataset_schema_version", "run_id", "run_group_id",
                "scenario_id", "behavior_class", "window_index", "window_start_utc",
                "window_end_utc", "persisted_request_count", "validation_status",
            ]
            with (batch / "provenance.csv").open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=provenance_fields)
                writer.writeheader()
                for index in range(1, 3):
                    writer.writerow({
                        "dataset_row_index": index,
                        "dataset_schema_version": DATASET_SCHEMA_VERSION,
                        "run_id": "run-1",
                        "run_group_id": "group-1",
                        "scenario_id": "normal",
                        "behavior_class": "ordinary_usage",
                        "window_index": index - 1,
                        "window_start_utc": f"2026-01-01T00:0{index - 1}:00Z",
                        "window_end_utc": f"2026-01-01T00:0{index}:00Z",
                        "persisted_request_count": 1,
                        "validation_status": "valid",
                    })
            (batch / "validation.json").write_text(json.dumps({
                "issues": [], "valid_window_count": 2, "valid_run_count": 1,
            }), encoding="utf-8")

            destination = Path(directory) / "consolidated"
            stats = consolidate_batches(
                batch_artifacts=(("batch-01", batch, 2),),
                destination=destination,
                expected_windows=2,
            )
            self.assertEqual(stats["run_group_count"], 1)
            with (destination / "features.csv").open(newline="", encoding="utf-8") as handle:
                self.assertEqual(next(csv.reader(handle)), features)
            with (destination / "provenance.csv").open(newline="", encoding="utf-8") as handle:
                self.assertEqual(next(csv.DictReader(handle))["dataset_row_index"], "1")
            validation = json.loads((destination / "validation.json").read_text(encoding="utf-8"))
            self.assertEqual(validation["model_feature_matrix"], "features.csv")

    def test_consolidation_rejects_validation_failure_and_duplicate_run_group(self):
        with tempfile.TemporaryDirectory() as directory:
            batch = Path(directory) / "batch"
            batch.mkdir()
            (batch / "validation.json").write_text(json.dumps({
                "issues": ["window 0 invalid"], "valid_window_count": 0,
            }), encoding="utf-8")
            with self.assertRaises(ValueError):
                consolidate_batches(
                    batch_artifacts=(("batch", batch, 1),),
                    destination=Path(directory) / "out",
                    expected_windows=1,
                )


if __name__ == "__main__":
    unittest.main()
