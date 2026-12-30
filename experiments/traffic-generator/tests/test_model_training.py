from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import joblib
import numpy as np

from experiments.dataset_collection.prepare_dataset import FEATURE_COLUMNS, PreparationError
from experiments.dataset_collection.train_models import (
    _fit_rf_pipeline,
    fit_isolation_forest_normal_only,
    orient_isolation_scores,
    select_threshold,
)


class ModelTrainingTests(unittest.TestCase):
    def test_isolation_forest_rejects_anomalous_training_observations(self) -> None:
        X = np.ones((3, len(FEATURE_COLUMNS)), dtype=float)
        with self.assertRaises(PreparationError):
            fit_isolation_forest_normal_only(X, np.array([0, 0, 1]), {"n_estimators": 10, "max_samples": "auto", "max_features": 1.0}, 7)

    def test_isolation_score_orientation_makes_larger_values_more_anomalous(self) -> None:
        np.testing.assert_allclose(orient_isolation_scores([0.4, -0.2]), [-0.4, 0.2])
        with self.assertRaises(PreparationError):
            orient_isolation_scores([float("nan")])

    def test_threshold_uses_f1_then_lower_false_positive_rate(self) -> None:
        threshold, metrics = select_threshold([0.1, 0.2, 0.8, 0.9], [0, 0, 1, 1])
        self.assertEqual(threshold, 0.8)
        self.assertEqual(metrics["f1"], 1.0)
        self.assertEqual(metrics["false_positive_rate"], 0.0)

    def test_threshold_rejects_single_class_validation(self) -> None:
        with self.assertRaises(PreparationError):
            select_threshold([0.1, 0.2], [0, 0])

    def test_random_forest_fit_is_reproducible_with_fixed_seed(self) -> None:
        X = np.asarray([[index, index % 2, 0.1 * index] for index in range(12)], dtype=float)
        y = np.asarray([0, 1] * 6, dtype=np.int8)
        parameters = {"n_estimators": 20, "max_depth": 4, "min_samples_leaf": 1, "max_features": "sqrt"}
        first = _fit_rf_pipeline(parameters, 123)
        second = _fit_rf_pipeline(parameters, 123)
        first.fit(X, y)
        second.fit(X, y)
        np.testing.assert_allclose(first.predict_proba(X), second.predict_proba(X))

    def test_pipeline_serialization_preserves_scores(self) -> None:
        X = np.asarray([[index, index % 2, 0.1 * index] for index in range(12)], dtype=float)
        y = np.asarray([0, 1] * 6, dtype=np.int8)
        pipeline = _fit_rf_pipeline({"n_estimators": 10, "max_depth": 3, "min_samples_leaf": 1, "max_features": "sqrt"}, 123)
        pipeline.fit(X, y)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "model.joblib"
            joblib.dump(pipeline, path)
            restored = joblib.load(path)
            np.testing.assert_allclose(pipeline.predict_proba(X), restored.predict_proba(X))

    def test_feature_contract_has_exact_order_and_no_metadata_predictor(self) -> None:
        self.assertEqual(
            FEATURE_COLUMNS,
            (
                "request_count", "unique_path_count", "unique_path_ratio", "client_error_ratio",
                "server_error_ratio", "not_found_ratio", "post_ratio", "mean_duration_ms",
                "max_duration_ms", "std_duration_ms", "mean_interarrival_ms", "std_interarrival_ms",
            ),
        )
        self.assertNotIn("scenario_id", FEATURE_COLUMNS)
        self.assertNotIn("ground_truth_label", FEATURE_COLUMNS)
        self.assertNotIn("window_start_utc", FEATURE_COLUMNS)


if __name__ == "__main__":
    unittest.main()
