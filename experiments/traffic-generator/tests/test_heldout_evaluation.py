from __future__ import annotations

import unittest
from pathlib import Path
import tempfile

import numpy as np

from experiments.dataset_collection.prepare_dataset import FEATURE_COLUMNS, PreparationError
from experiments.dataset_collection.evaluate_heldout import (
    apply_frozen_threshold,
    calculate_metrics,
    evaluate,
    preflight,
)


PREPARED_ROOT = Path("experiments/dataset_collection/main-collection/prepared")
MODELING_ROOT = Path("experiments/dataset_collection/main-collection/modeling")


class HeldOutEvaluationTests(unittest.TestCase):
    @unittest.skipUnless((PREPARED_ROOT / "manifest.json").is_file(), "prepared dataset is not available")
    def test_preflight_verifies_frozen_artifacts_before_test_rows_are_loaded(self) -> None:
        context = preflight(PREPARED_ROOT, MODELING_ROOT)
        self.assertTrue(context["prepared_verification"]["source_hashes_verified"])
        self.assertFalse(context["test_rows_loaded"])
        self.assertEqual(context["configs"]["random_forest"]["threshold"], 0.255)
        self.assertEqual(context["configs"]["isolation_forest"]["threshold"], 0.5420765235810269)

    @unittest.skipUnless((PREPARED_ROOT / "manifest.json").is_file(), "prepared dataset is not available")
    def test_frozen_evaluation_preserves_test_support_and_writes_machine_readable_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = evaluate(PREPARED_ROOT, MODELING_ROOT, Path(temporary))
            self.assertTrue(result["manifest"]["frozen_models_loaded_without_fit"])
            self.assertEqual(result["manifest"]["test_partition"]["windows"], 120)
            self.assertEqual(result["metrics"]["random_forest"]["test_metrics"]["support"], 120)
            self.assertTrue((Path(temporary) / "test_predictions.csv").is_file())

    def test_threshold_is_applied_exactly_without_reselection(self) -> None:
        result = apply_frozen_threshold([0.254999, 0.255, 0.8], 0.255)
        np.testing.assert_array_equal(result, [0, 1, 1])

    def test_metric_calculation_includes_specificity_and_fpr(self) -> None:
        result = calculate_metrics([0, 0, 1, 1], [0.1, 0.8, 0.2, 0.9], 0.5)
        self.assertEqual(result["confusion_matrix"], {"tn": 1, "fp": 1, "fn": 1, "tp": 1})
        self.assertEqual(result["specificity"], 0.5)
        self.assertEqual(result["false_positive_rate"], 0.5)
        self.assertEqual(result["roc_auc"], 0.75)

    def test_nonfinite_scores_and_invalid_labels_are_rejected(self) -> None:
        with self.assertRaises(PreparationError):
            apply_frozen_threshold([float("nan")], 0.5)
        with self.assertRaises(PreparationError):
            calculate_metrics([0, 2], [0.1, 0.9], 0.5)

    def test_predictor_contract_contains_only_original_features(self) -> None:
        self.assertEqual(len(FEATURE_COLUMNS), 12)
        self.assertNotIn("dataset_row_index", FEATURE_COLUMNS)
        self.assertNotIn("ground_truth_label", FEATURE_COLUMNS)
        self.assertNotIn("scenario_id", FEATURE_COLUMNS)


if __name__ == "__main__":
    unittest.main()
