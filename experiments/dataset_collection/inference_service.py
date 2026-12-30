"""Loopback-only HTTP inference service for the frozen Random Forest model.

The service is intentionally small and uses only the standard-library HTTP
server around the already installed NumPy/scikit-learn/joblib environment. It
loads and verifies the frozen artifact once at startup; it never fits a model.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import sys
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping, Sequence

import joblib
import numpy as np
import sklearn

from experiments.dataset_collection.prepare_dataset import FEATURE_COLUMNS, sha256_file


MODEL_NAME = "random_forest"
MODEL_VERSION = "phase-11.7-11.8/1.0.0"
FEATURE_SCHEMA = "api-behavior-window/1.0.0"
FEATURE_SCHEMA_VERSION_FIELD = "feature_schema"
INTEGER_FEATURES = frozenset({"request_count", "unique_path_count"})
RATIO_FEATURES = frozenset({"unique_path_ratio", "client_error_ratio", "server_error_ratio", "not_found_ratio", "post_ratio"})
NONNEGATIVE_FEATURES = frozenset(FEATURE_COLUMNS)
MAX_BODY_BYTES = 16 * 1024
REQUEST_TIMEOUT_SECONDS = 5.0
MAX_REQUEST_TIMEOUT_SECONDS = 30.0
ALLOWED_REQUEST_KEYS = frozenset((*FEATURE_COLUMNS, FEATURE_SCHEMA_VERSION_FIELD))


class ServiceStartupError(RuntimeError):
    """Raised when frozen inference artifacts cannot be trusted or loaded."""


class RequestValidationError(ValueError):
    """Raised when an inference request violates the strict API contract."""


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ServiceStartupError(f"cannot read trusted JSON artifact: {path}") from exc
    if not isinstance(value, dict):
        raise ServiceStartupError(f"trusted JSON object required: {path}")
    return value


def _runtime_dependencies() -> dict[str, str]:
    return {
        "python": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "numpy": np.__version__,
        "scikit_learn": sklearn.__version__,
        "joblib": joblib.__version__,
    }


def _resolve_loopback_host(host: str) -> str:
    if host == "localhost":
        return "127.0.0.1"
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError("host must be localhost or a loopback IP address") from exc
    if not address.is_loopback or address.version != 4:
        raise ValueError("inference service accepts only an IPv4 loopback host")
    return host


def _verify_hashes(modeling_root: Path, evaluation_manifest: Mapping[str, Any]) -> dict[str, str]:
    expected_hashes = evaluation_manifest.get("frozen_artifact_sha256")
    if not isinstance(expected_hashes, dict):
        raise ServiceStartupError("Phase 11.9 evaluation manifest has no frozen artifact hashes")
    actual_hashes: dict[str, str] = {}
    for relative, expected in expected_hashes.items():
        path = modeling_root / str(relative)
        if not path.is_file():
            raise ServiceStartupError(f"missing trusted modeling artifact: {relative}")
        actual = sha256_file(path)
        actual_hashes[str(relative)] = actual
        if actual != expected:
            raise ServiceStartupError(f"trusted artifact hash mismatch: {relative}")
    return actual_hashes


@dataclass(frozen=True)
class FrozenModel:
    pipeline: Any
    threshold: float
    model_name: str
    model_version: str
    feature_schema: str
    artifact_hashes: Mapping[str, str]
    dependencies: Mapping[str, str]

    def predict(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        vector = validate_payload(payload)
        estimator = self.pipeline.named_steps[MODEL_NAME]
        class_index = list(estimator.classes_).index(1)
        score = float(self.pipeline.predict_proba(vector)[0, class_index])
        if not math.isfinite(score):
            raise RuntimeError("frozen model returned a non-finite anomaly score")
        return {
            "model_name": self.model_name,
            "model_version": self.model_version,
            "feature_schema": self.feature_schema,
            "anomaly_score": score,
            "decision_threshold": self.threshold,
            "anomalous": bool(score >= self.threshold),
        }


def load_frozen_model(modeling_root: Path, evaluation_root: Path) -> FrozenModel:
    """Verify and load the trusted model exactly once."""

    modeling_root = modeling_root.resolve()
    evaluation_root = evaluation_root.resolve()
    try:
        evaluation_manifest = _read_json(evaluation_root / "evaluation_manifest.json")
        modeling_manifest = _read_json(modeling_root / "manifest.json")
        dependencies_manifest = _read_json(modeling_root / "dependencies.json")
        feature_schema_manifest = _read_json(modeling_root / "feature_schema.json")
        config = _read_json(modeling_root / MODEL_NAME / "config.json")
        validation_metrics = _read_json(modeling_root / "validation_metrics.json")
    except ServiceStartupError:
        raise
    except Exception as exc:
        raise ServiceStartupError("cannot read frozen inference artifacts") from exc

    if evaluation_manifest.get("evaluation_version") != "phase-11.9/1.0.0":
        raise ServiceStartupError("unsupported held-out evaluation manifest version")
    if evaluation_manifest.get("primary_candidate", {}).get("model") != MODEL_NAME:
        raise ServiceStartupError("Random Forest is not the frozen primary candidate")
    if evaluation_manifest.get("primary_candidate", {}).get("changed_by_test") is not False:
        raise ServiceStartupError("primary candidate was not frozen before test evaluation")
    if tuple(evaluation_manifest.get("feature_columns", ())) != FEATURE_COLUMNS:
        raise ServiceStartupError("evaluation manifest feature order mismatch")
    if tuple(modeling_manifest.get("feature_columns", ())) != FEATURE_COLUMNS:
        raise ServiceStartupError("modeling manifest feature order mismatch")
    if modeling_manifest.get("model_version") != MODEL_VERSION:
        raise ServiceStartupError("unsupported frozen model version")
    if modeling_manifest.get("source_hashes_verified") is not True:
        raise ServiceStartupError("source hashes were not verified during model creation")
    if tuple(feature_schema_manifest.get("columns", ())) != FEATURE_COLUMNS or feature_schema_manifest.get("schema") != FEATURE_SCHEMA:
        raise ServiceStartupError("feature schema artifact mismatch")
    if config.get("model") != MODEL_NAME or tuple(config.get("feature_columns", ())) != FEATURE_COLUMNS:
        raise ServiceStartupError("Random Forest config does not match the canonical feature contract")
    if config.get("threshold") != validation_metrics.get(MODEL_NAME, {}).get("threshold"):
        raise ServiceStartupError("persisted Random Forest threshold does not match validation selection")
    if not isinstance(config.get("threshold"), (int, float)) or isinstance(config.get("threshold"), bool) or not math.isfinite(float(config["threshold"])):
        raise ServiceStartupError("frozen threshold is not a finite numeric value")

    runtime = _runtime_dependencies()
    for name, expected in dependencies_manifest.items():
        if runtime.get(name) != expected:
            raise ServiceStartupError(f"dependency version mismatch for {name}")
    actual_hashes = _verify_hashes(modeling_root, evaluation_manifest)
    expected_model_path = modeling_root / "random_forest" / "model.joblib"
    try:
        pipeline = joblib.load(expected_model_path)
    except Exception as exc:
        raise ServiceStartupError("cannot deserialize the frozen Random Forest") from exc
    if not hasattr(pipeline, "named_steps") or MODEL_NAME not in pipeline.named_steps:
        raise ServiceStartupError("serialized artifact is not the expected Random Forest pipeline")
    if getattr(pipeline, "n_features_in_", None) != len(FEATURE_COLUMNS):
        raise ServiceStartupError("serialized Random Forest feature count mismatch")
    estimator = pipeline.named_steps[MODEL_NAME]
    if list(getattr(estimator, "classes_", ())) != [0, 1]:
        raise ServiceStartupError("serialized Random Forest does not contain normal and anomalous classes")
    for parameter, expected in config.get("parameters", {}).items():
        if estimator.get_params().get(parameter) != expected:
            raise ServiceStartupError(f"serialized Random Forest parameter mismatch: {parameter}")
    return FrozenModel(
        pipeline=pipeline,
        threshold=float(config["threshold"]),
        model_name=MODEL_NAME,
        model_version=MODEL_VERSION,
        feature_schema=FEATURE_SCHEMA,
        artifact_hashes=actual_hashes,
        dependencies=runtime,
    )


def validate_payload(payload: Mapping[str, Any]) -> np.ndarray:
    if not isinstance(payload, dict):
        raise RequestValidationError("JSON request body must be an object")
    keys = set(payload)
    missing = sorted(ALLOWED_REQUEST_KEYS - keys)
    additional = sorted(keys - ALLOWED_REQUEST_KEYS)
    if missing:
        raise RequestValidationError(f"missing request fields: {', '.join(missing)}")
    if additional:
        raise RequestValidationError(f"additional request fields are not allowed: {', '.join(additional)}")
    if payload[FEATURE_SCHEMA_VERSION_FIELD] != FEATURE_SCHEMA:
        raise RequestValidationError("invalid feature_schema")

    values: dict[str, float] = {}
    for feature in FEATURE_COLUMNS:
        raw = payload[feature]
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise RequestValidationError(f"feature {feature} must be numeric and not boolean")
        value = float(raw)
        if not math.isfinite(value):
            raise RequestValidationError(f"feature {feature} must be finite")
        if value < 0:
            raise RequestValidationError(f"feature {feature} must be non-negative")
        if feature in RATIO_FEATURES and value > 1:
            raise RequestValidationError(f"feature {feature} must be within [0, 1]")
        if feature in INTEGER_FEATURES and not value.is_integer():
            raise RequestValidationError(f"feature {feature} must be integer-valued")
        values[feature] = value

    request_count = values["request_count"]
    unique_path_count = values["unique_path_count"]
    if unique_path_count > request_count:
        raise RequestValidationError("unique_path_count cannot exceed request_count")
    expected_ratio = unique_path_count / request_count if request_count else 0.0
    if not math.isclose(values["unique_path_ratio"], expected_ratio, rel_tol=1e-9, abs_tol=1e-9):
        raise RequestValidationError("unique_path_ratio is inconsistent with request_count and unique_path_count")
    if values["max_duration_ms"] < values["mean_duration_ms"]:
        raise RequestValidationError("max_duration_ms cannot be less than mean_duration_ms")
    return np.asarray([[values[feature] for feature in FEATURE_COLUMNS]], dtype=np.float64)


class _InferenceHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], service: FrozenModel, request_timeout: float) -> None:
        super().__init__(address, InferenceRequestHandler)
        self.service = service
        self.request_timeout = request_timeout

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(self.request_timeout)
        return connection, address


class InferenceRequestHandler(BaseHTTPRequestHandler):
    server: _InferenceHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        # Request bodies and feature values must never be logged.
        return

    def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _error(self, status: int, message: str) -> None:
        self._send_json(status, {"error": message})

    def do_GET(self) -> None:
        if self.path != "/health":
            self._error(HTTPStatus.NOT_FOUND, "not found")
            return
        self._send_json(HTTPStatus.OK, {
            "status": "ready",
            "ready": True,
            "model_name": self.server.service.model_name,
            "model_version": self.server.service.model_version,
            "feature_schema": self.server.service.feature_schema,
        })

    def do_POST(self) -> None:
        if self.path != "/predict":
            self._error(HTTPStatus.NOT_FOUND, "not found")
            return
        content_type = self.headers.get("Content-Type", "")
        if not content_type.lower().split(";", 1)[0].strip() == "application/json":
            self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json")
            return
        transfer_encoding = self.headers.get("Transfer-Encoding")
        if transfer_encoding:
            self._error(HTTPStatus.BAD_REQUEST, "Transfer-Encoding is not supported")
            return
        content_length = self.headers.get("Content-Length")
        try:
            length = int(content_length) if content_length is not None else -1
        except ValueError:
            length = -1
        if length < 0:
            self._error(HTTPStatus.LENGTH_REQUIRED, "Content-Length is required")
            return
        if length > MAX_BODY_BYTES:
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request body is too large")
            return
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise RequestValidationError("request body is incomplete")
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RequestValidationError, TimeoutError, OSError):
            self._error(HTTPStatus.BAD_REQUEST, "malformed JSON request body")
            return
        try:
            response = self.server.service.predict(payload)
        except RequestValidationError as exc:
            self._error(HTTPStatus.BAD_REQUEST, str(exc))
            return
        except Exception:
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "inference failed")
            return
        self._send_json(HTTPStatus.OK, response)


def create_server(service: FrozenModel, host: str = "127.0.0.1", port: int = 8765, request_timeout: float = REQUEST_TIMEOUT_SECONDS) -> _InferenceHTTPServer:
    bound_host = _resolve_loopback_host(host)
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    if request_timeout <= 0 or request_timeout > MAX_REQUEST_TIMEOUT_SECONDS or not math.isfinite(request_timeout):
        raise ValueError(f"request_timeout must be within (0, {MAX_REQUEST_TIMEOUT_SECONDS}] seconds")
    return _InferenceHTTPServer((bound_host, port), service, request_timeout)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--modeling", type=Path, default=Path("experiments/dataset_collection/main-collection/modeling"))
    parser.add_argument("--evaluation", type=Path, default=Path("experiments/dataset_collection/main-collection/test-evaluation"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--max-body-bytes", type=int, default=MAX_BODY_BYTES)
    parser.add_argument("--request-timeout", type=float, default=REQUEST_TIMEOUT_SECONDS)
    args = parser.parse_args(argv)
    if args.max_body_bytes != MAX_BODY_BYTES:
        parser.error(f"--max-body-bytes is fixed at {MAX_BODY_BYTES} for this service")
    try:
        service = load_frozen_model(args.modeling, args.evaluation)
        server = create_server(service, args.host, args.port, args.request_timeout)
    except (ServiceStartupError, ValueError, OSError) as exc:
        print(f"inference service startup failure: {exc}", file=sys.stderr)
        return 2
    print(f"inference service ready on http://{server.server_address[0]}:{server.server_address[1]}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
