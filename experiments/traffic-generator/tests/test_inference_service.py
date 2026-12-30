from __future__ import annotations

import csv
import http.client
import json
import shutil
import tempfile
import threading
import unittest
from pathlib import Path

from experiments.dataset_collection.inference_service import (
    FEATURE_COLUMNS,
    FEATURE_SCHEMA,
    FrozenModel,
    RequestValidationError,
    ServiceStartupError,
    create_server,
    load_frozen_model,
    validate_payload,
)


PREPARED_ROOT = Path("experiments/dataset_collection/main-collection/prepared")
MODELING_ROOT = Path("experiments/dataset_collection/main-collection/modeling")
EVALUATION_ROOT = Path("experiments/dataset_collection/main-collection/test-evaluation")


def _valid_payload() -> dict[str, object]:
    return {
        "feature_schema": FEATURE_SCHEMA,
        "request_count": 17,
        "unique_path_count": 3,
        "unique_path_ratio": 3 / 17,
        "client_error_ratio": 2 / 17,
        "server_error_ratio": 0.0,
        "not_found_ratio": 2 / 17,
        "post_ratio": 0.0,
        "mean_duration_ms": 0.11764705882352944,
        "max_duration_ms": 1.0,
        "std_duration_ms": 0.3221897393100000,
        "mean_interarrival_ms": 3338.7896875,
        "std_interarrival_ms": 3163.600952351148,
    }


class InferenceServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.service = load_frozen_model(MODELING_ROOT, EVALUATION_ROOT)
        cls.server = create_server(cls.service, port=0)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.host, cls.port = cls.server.server_address

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def request(self, method: str, path: str, body: object | None = None, headers: dict[str, str] | None = None):
        connection = http.client.HTTPConnection(self.host, self.port, timeout=5)
        data = None
        request_headers = dict(headers or {})
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")
        connection.request(method, path, body=data, headers=request_headers)
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        parsed = json.loads(raw.decode("utf-8")) if raw else None
        return response.status, parsed

    def test_health_reports_ready_frozen_model(self) -> None:
        status, body = self.request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ready")
        self.assertEqual(body["model_name"], "random_forest")
        self.assertEqual(body["feature_schema"], FEATURE_SCHEMA)

    def test_prediction_matches_persisted_validation_predictions(self) -> None:
        with (PREPARED_ROOT / "validation" / "features.csv").open(newline="", encoding="utf-8") as feature_handle:
            feature_rows = list(csv.DictReader(feature_handle))
        with (MODELING_ROOT / "validation_predictions.csv").open(newline="", encoding="utf-8") as prediction_handle:
            prediction_rows = list(csv.DictReader(prediction_handle))
        self.assertEqual(len(feature_rows), len(prediction_rows))
        for feature, expected in zip(feature_rows, prediction_rows):
            payload = {"feature_schema": FEATURE_SCHEMA, **{name: float(feature[name]) for name in FEATURE_COLUMNS}}
            status, body = self.request("POST", "/predict", payload)
            self.assertEqual(status, 200)
            self.assertAlmostEqual(body["anomaly_score"], float(expected["random_forest_score"]), places=15)
            self.assertEqual(body["anomalous"], expected["random_forest_predicted_label"] == "anomalous")

    def test_request_shape_schema_types_ranges_and_consistency_are_strict(self) -> None:
        valid = _valid_payload()
        for mutation in (
            lambda value: value.pop("post_ratio"),
            lambda value: value.update(extra=1),
            lambda value: value.update(feature_schema="wrong"),
            lambda value: value.update(request_count=True),
            lambda value: value.update(request_count=-1),
            lambda value: value.update(client_error_ratio=1.1),
            lambda value: value.update(unique_path_ratio=0.1),
            lambda value: value.update(max_duration_ms=0.01),
        ):
            candidate = dict(valid)
            mutation(candidate)
            with self.assertRaises(RequestValidationError):
                validate_payload(candidate)

    def test_http_rejects_malformed_oversized_and_wrong_content_type_requests(self) -> None:
        status, _ = self.request("POST", "/predict", b"{bad", {"Content-Type": "application/json"})
        self.assertEqual(status, 400)
        status, _ = self.request("POST", "/predict", _valid_payload(), {"Content-Type": "text/plain"})
        self.assertEqual(status, 415)
        oversized = b"{" + b"a" * (16 * 1024) + b"}"
        status, _ = self.request("POST", "/predict", oversized, {"Content-Type": "application/json"})
        self.assertEqual(status, 413)

    def test_non_loopback_binding_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            create_server(self.service, host="0.0.0.0", port=0)

    def test_startup_rejects_tampered_frozen_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            copied_modeling = root / "modeling"
            copied_evaluation = root / "evaluation"
            shutil.copytree(MODELING_ROOT, copied_modeling)
            shutil.copytree(EVALUATION_ROOT, copied_evaluation)
            config_path = copied_modeling / "random_forest" / "config.json"
            config = json.loads(config_path.read_text(encoding="utf-8"))
            config["threshold"] = 0.256
            config_path.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaises(ServiceStartupError):
                load_frozen_model(copied_modeling, copied_evaluation)


if __name__ == "__main__":
    unittest.main()
