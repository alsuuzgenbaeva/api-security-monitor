from __future__ import annotations

import json
import math
import random
import string
from collections.abc import Callable

from .models import RequestSpec, ScenarioPlan
from .timing import CANONICAL_WINDOW_SECONDS, WINDOW_BOUNDARY_MARGIN_SECONDS


DEFAULT_DURATION_SECONDS = 60.0
MONITORED_TEST_PATH = "/api/test"


def _offsets(rng: random.Random, count: int, duration: float, mode: str) -> list[float]:
    boundary_margin = (
        WINDOW_BOUNDARY_MARGIN_SECONDS if duration >= CANONICAL_WINDOW_SECONDS else 0.001
    )
    latest = max(0.001, duration - boundary_margin)
    if mode == "burst":
        centers = sorted((rng.uniform(0.15, 0.35), rng.uniform(0.65, 0.85)))
        values = [min(latest, max(0.0, rng.gauss(centers[index % 2] * duration, duration * 0.035)))
                  for index in range(count)]
    elif mode == "front_loaded":
        values = [min(latest, rng.random() ** 2 * duration) for _ in range(count)]
    else:
        values = [rng.uniform(0.0, latest) for _ in range(count)]

    # Aligned dataset runs must have a non-empty request set in every canonical
    # 60-second window. Preserve the selected timing distribution while moving
    # only one overrepresented request into each missing window.
    window_count = int(round(duration / 60.0)) if duration >= 60.0 else 0
    if window_count > 1 and math.isclose(duration / 60.0, window_count):
        if count < window_count:
            raise ValueError("An aligned scenario needs at least one request per 60-second window")
        values = [
            min(
                value,
                min(duration, (math.floor(value / CANONICAL_WINDOW_SECONDS) + 1)
                    * CANONICAL_WINDOW_SECONDS) - boundary_margin,
            )
            for value in values
        ]
        for window_index in range(window_count):
            window_start = window_index * CANONICAL_WINDOW_SECONDS
            window_end = min(duration, window_start + CANONICAL_WINDOW_SECONDS)
            if any(window_start <= value < window_end for value in values):
                continue
            donor_index = next(
                index for index, value in enumerate(values)
                if sum(
                    math.floor(value / CANONICAL_WINDOW_SECONDS) * CANONICAL_WINDOW_SECONDS <= candidate
                    < min(duration, math.floor(value / CANONICAL_WINDOW_SECONDS)
                          * CANONICAL_WINDOW_SECONDS + CANONICAL_WINDOW_SECONDS)
                    for candidate in values
                ) > 1
            )
            values[donor_index] = min(window_end - boundary_margin, window_start + 0.5)
    return sorted(values)


def _missing_path(rng: random.Random, index: int) -> str:
    token = "".join(rng.choice(string.ascii_lowercase) for _ in range(6))
    return f"/api/test/benign-missing/{index}-{token}"


def _post_body(scenario_id: str, sequence: int) -> bytes:
    return json.dumps({"experiment": scenario_id, "sequence": sequence}, separators=(",", ":")).encode()


def _spec(method: str, path: str, sequence: int, offset: float, scenario_id: str) -> RequestSpec:
    if method == "POST":
        return RequestSpec(
            sequence=sequence,
            scheduled_offset_seconds=offset,
            method=method,
            path=path,
            body=_post_body(scenario_id, sequence),
            content_type="application/json",
        )
    return RequestSpec(sequence, offset, method, path)


def _count(duration: float, rate: float) -> int:
    return max(1, int(duration * rate))


def _build_plan(
    scenario_id: str,
    label: str,
    behavior_class: str,
    seed: int,
    duration: float,
    rate: float,
    chooser: Callable[[random.Random, int], tuple[str, str]],
    timing: str = "spread",
    request_count: int | None = None,
) -> ScenarioPlan:
    rng = random.Random(seed)
    count = request_count if request_count is not None else _count(duration, rate)
    requests = tuple(
        _spec(method, path, sequence, offset, scenario_id)
        for sequence, (offset, (method, path)) in enumerate(
            zip(_offsets(rng, count, duration, timing),
                (chooser(rng, index) for index in range(count)), strict=True),
            start=1,
        )
    )
    return ScenarioPlan(
        scenario_id=scenario_id,
        ground_truth_label=label,
        behavior_class=behavior_class,
        seed=seed,
        duration_seconds=duration,
        target_rate_per_second=rate,
        requests=requests,
        parameters={"timing": timing, "requested_count": count},
    )


def _mostly_valid(rng: random.Random, index: int) -> tuple[str, str]:
    roll = rng.random()
    if roll < 0.06:
        return "GET", _missing_path(rng, index)
    if roll < 0.10:
        return "HEAD", MONITORED_TEST_PATH
    return "GET", MONITORED_TEST_PATH


def _valid_mix(rng: random.Random, index: int) -> tuple[str, str]:
    choices = [
        ("GET", MONITORED_TEST_PATH),
        ("HEAD", MONITORED_TEST_PATH),
        ("OPTIONS", MONITORED_TEST_PATH),
        ("GET", f"{MONITORED_TEST_PATH}?view=summary"),
        ("GET", f"{MONITORED_TEST_PATH}?view=requests"),
        ("GET", f"{MONITORED_TEST_PATH}?view=events"),
        ("GET", f"{MONITORED_TEST_PATH}?view=dashboard"),
        ("POST", "/api/demo/payload"),
    ]
    return choices[index % len(choices)]


def _occasional_errors(rng: random.Random, index: int) -> tuple[str, str]:
    if rng.random() < 0.18:
        return "GET", _missing_path(rng, index)
    return "GET", MONITORED_TEST_PATH


def _excessive(rng: random.Random, index: int) -> tuple[str, str]:
    roll = rng.random()
    if roll < 0.12:
        return "GET", _missing_path(rng, index)
    if roll < 0.25:
        return "GET", MONITORED_TEST_PATH
    if roll < 0.35:
        return "HEAD", MONITORED_TEST_PATH
    return "GET", MONITORED_TEST_PATH


def _diverse(rng: random.Random, index: int) -> tuple[str, str]:
    if index % 3 != 0:
        return "GET", _missing_path(rng, index)
    return "GET", MONITORED_TEST_PATH


def _abnormal_errors(rng: random.Random, index: int) -> tuple[str, str]:
    # The normal scenarios also contain benign 404s; this scenario changes the
    # rate and timing distribution, rather than making one status a label.
    if rng.random() < 0.68:
        return "GET", _missing_path(rng, index)
    return _mostly_valid(rng, index)


def _combined(rng: random.Random, index: int) -> tuple[str, str]:
    if index % 5 == 0:
        return _valid_mix(rng, index)
    if rng.random() < 0.42:
        return "GET", _missing_path(rng, index)
    return _valid_mix(rng, index)


SCENARIOS: dict[str, dict[str, object]] = {
    "normal": {"label": "normal", "class": "ordinary_usage", "rate": 0.45, "chooser": _mostly_valid},
    "legitimate_high_frequency": {
        "label": "normal", "class": "legitimate_high_frequency", "rate": 2.5, "chooser": _mostly_valid,
    },
    "benign_burst": {
        "label": "normal", "class": "benign_burst", "rate": 1.2, "chooser": _mostly_valid, "timing": "burst",
    },
    "varied_endpoints_methods": {
        "label": "normal", "class": "varied_endpoints_methods", "rate": 0.8, "chooser": _valid_mix,
    },
    "occasional_benign_errors": {
        "label": "normal", "class": "occasional_benign_errors", "rate": 0.8, "chooser": _occasional_errors,
    },
    "excessive_request_activity": {
        "label": "anomalous", "class": "excessive_request_activity", "rate": 5.0, "chooser": _excessive,
    },
    "endpoint_diversity": {
        "label": "anomalous", "class": "endpoint_diversity", "rate": 0.9, "chooser": _diverse,
    },
    "abnormal_error_rate": {
        "label": "anomalous", "class": "abnormal_error_rate", "rate": 1.0, "chooser": _abnormal_errors,
    },
    "combined_behavioral_anomalies": {
        "label": "anomalous", "class": "combined_behavioral_anomalies", "rate": 3.5,
        "chooser": _combined, "timing": "burst",
    },
}


def scenario_ids() -> tuple[str, ...]:
    return tuple(SCENARIOS)


def build_scenario(
    scenario_id: str,
    *,
    seed: int,
    duration_seconds: float = DEFAULT_DURATION_SECONDS,
    request_count: int | None = None,
    rate_per_second: float | None = None,
) -> ScenarioPlan:
    try:
        definition = SCENARIOS[scenario_id]
    except KeyError as exc:
        raise ValueError(f"Unknown scenario: {scenario_id}") from exc
    rate = float(rate_per_second if rate_per_second is not None else definition["rate"])
    return _build_plan(
        scenario_id,
        str(definition["label"]),
        str(definition["class"]),
        seed,
        duration_seconds,
        rate,
        definition["chooser"],  # type: ignore[arg-type]
        str(definition.get("timing", "spread")),
        request_count,
    )
