from __future__ import annotations

import unittest

from experiments.dataset_collection.prepare_dataset import (
    FEATURE_COLUMNS,
    PreparationError,
    _split_rows,
    resolve_logical_groups,
    run_training_eda,
    split_for_batch,
    validate_feature_header,
    validate_feature_values,
    validate_source_rows,
)


def _feature_row(value: str = "1") -> dict[str, str]:
    return {feature: value for feature in FEATURE_COLUMNS}


class DatasetPreparationTests(unittest.TestCase):
    def test_replacement_group_resolves_to_logical_plan_group(self) -> None:
        plan = {
            "batches": [{
                "batch_id": "batch-01",
                "run_groups": [{
                    "run_group_id": "main-b01-g01",
                    "scenario_id": "normal",
                    "ground_truth_label": "normal",
                    "seed": 7,
                }],
            }],
        }
        checkpoint = {
            "accepted_run_groups": ["main-b01-g01-replacement-02"],
            "accepted_artifacts": [{
                "run_groups": ["main-b01-g01-replacement-02"],
                "plan_run_groups": ["main-b01-g01"],
            }],
        }
        self.assertEqual(
            resolve_logical_groups(plan, checkpoint),
            {"main-b01-g01-replacement-02": "main-b01-g01"},
        )

    def test_split_assignment_is_fixed_by_whole_batches(self) -> None:
        self.assertEqual(split_for_batch("batch-01"), "train")
        self.assertEqual(split_for_batch("batch-06"), "train")
        self.assertEqual(split_for_batch("batch-07"), "validation")
        self.assertEqual(split_for_batch("batch-08"), "validation")
        self.assertEqual(split_for_batch("batch-09"), "test")
        self.assertEqual(split_for_batch("batch-10"), "test")
        with self.assertRaises(PreparationError):
            split_for_batch("batch-11")

    def test_split_rows_uses_logical_batch_for_replacement_group(self) -> None:
        dataset = [{
            "dataset_row_index": "1",
            "dataset_schema_version": "behavior-dataset/1.0.0",
            "ground_truth_label": "normal",
            **_feature_row(),
        }]
        labels = [{"dataset_row_index": "1", "ground_truth_label": "normal"}]
        provenance = [{
            "dataset_row_index": "1",
            "batch_id": "batch-01",
            "dataset_schema_version": "behavior-dataset/1.0.0",
            "run_id": "run-1",
            "run_group_id": "main-b01-g01-replacement-02",
            "scenario_id": "normal",
            "behavior_class": "normal",
            "window_index": "0",
            "window_start_utc": "2026-12-30T00:00:00Z",
            "window_end_utc": "2026-12-30T00:01:00Z",
            "persisted_request_count": "1",
            "validation_status": "valid",
        }]
        plan_groups = {
            "main-b01-g01": {
                "batch_id": "batch-01",
                "scenario_id": "normal",
                "ground_truth_label": "normal",
            },
        }
        split_rows = _split_rows(
            dataset,
            provenance,
            labels,
            {"main-b01-g01-replacement-02": "main-b01-g01"},
            plan_groups,
            {"main-b01-g01-replacement-02": {}},
        )
        self.assertEqual(len(split_rows["train"]), 1)
        self.assertEqual(split_rows["train"][0]["logical_plan_group_id"], "main-b01-g01")

    def test_feature_contract_rejects_metadata_columns(self) -> None:
        with self.assertRaises(PreparationError):
            validate_feature_header((*FEATURE_COLUMNS, "ground_truth_label"))

    def test_invalid_nonfinite_feature_is_rejected(self) -> None:
        row = _feature_row()
        row["mean_duration_ms"] = "NaN"
        with self.assertRaises(PreparationError):
            validate_feature_values([row])

    def test_row_correspondence_is_required(self) -> None:
        dataset = [{
            "dataset_row_index": "1",
            "dataset_schema_version": "behavior-dataset/1.0.0",
            "ground_truth_label": "normal",
            **_feature_row(),
        }]
        features = [_feature_row()]
        labels = [{"dataset_row_index": "2", "ground_truth_label": "normal"}]
        provenance = [{"dataset_row_index": "1", "dataset_schema_version": "behavior-dataset/1.0.0",
                       "run_id": "run-1", "run_group_id": "group-1", "scenario_id": "normal",
                       "behavior_class": "normal", "window_index": "0",
                       "window_start_utc": "2026-12-30T00:00:00Z", "window_end_utc": "2026-12-30T00:01:00Z",
                       "persisted_request_count": "1", "validation_status": "valid"}]
        with self.assertRaises(PreparationError):
            validate_source_rows(dataset, features, labels, provenance)

    def test_training_eda_rejects_held_out_split(self) -> None:
        with self.assertRaises(PreparationError):
            run_training_eda(
                [_feature_row()],
                [{"dataset_row_index": "1", "ground_truth_label": "normal"}],
                [{"run_group_id": "group-1", "split_name": "validation"}],
                split_name="validation",
            )

    def test_training_eda_reports_conflicting_identical_vectors(self) -> None:
        features = [_feature_row(), _feature_row()]
        labels = [
            {"dataset_row_index": "1", "ground_truth_label": "normal"},
            {"dataset_row_index": "2", "ground_truth_label": "anomalous"},
        ]
        provenance = [
            {"run_group_id": "group-1", "split_name": "train", "scenario_id": "normal"},
            {"run_group_id": "group-2", "split_name": "train", "scenario_id": "abnormal_error_rate"},
        ]
        result = run_training_eda(features, labels, provenance, split_name="train")
        self.assertEqual(len(result["identical_feature_vectors"]), 1)
        self.assertTrue(result["identical_feature_vectors"][0]["label_conflict"])
        self.assertEqual(result["held_out_splits_analyzed"], [])


if __name__ == "__main__":
    unittest.main()
