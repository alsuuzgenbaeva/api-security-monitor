package com.apisecurity.monitor.ml.feature;

import java.util.List;

public record HttpBehaviorFeatureVector(
        long requestCount,
        long uniquePathCount,
        double uniquePathRatio,
        double clientErrorRatio,
        double serverErrorRatio,
        double notFoundRatio,
        double postRatio,
        double meanDurationMs,
        double maxDurationMs,
        double stdDurationMs,
        double meanInterarrivalMs,
        double stdInterarrivalMs
) {

    public HttpBehaviorFeatureVector {
        if (requestCount < 1) {
            throw new IllegalArgumentException("Request count must be positive");
        }
        if (uniquePathCount < 1 || uniquePathCount > requestCount) {
            throw new IllegalArgumentException("Unique path count is outside the valid range");
        }
        requireRatio(uniquePathRatio, "Unique path ratio");
        requireRatio(clientErrorRatio, "Client error ratio");
        requireRatio(serverErrorRatio, "Server error ratio");
        requireRatio(notFoundRatio, "Not-found ratio");
        requireRatio(postRatio, "POST ratio");
        requireNonNegativeFinite(meanDurationMs, "Mean duration");
        requireNonNegativeFinite(maxDurationMs, "Maximum duration");
        requireNonNegativeFinite(stdDurationMs, "Duration standard deviation");
        requireNonNegativeFinite(meanInterarrivalMs, "Mean inter-arrival time");
        requireNonNegativeFinite(stdInterarrivalMs, "Inter-arrival standard deviation");
        if (meanDurationMs > maxDurationMs) {
            throw new IllegalArgumentException("Mean duration must not exceed maximum duration");
        }
    }

    public String schemaId() {
        return HttpBehaviorFeatureSchema.ID;
    }

    public List<Number> orderedValues() {
        return List.of(
                requestCount,
                uniquePathCount,
                uniquePathRatio,
                clientErrorRatio,
                serverErrorRatio,
                notFoundRatio,
                postRatio,
                meanDurationMs,
                maxDurationMs,
                stdDurationMs,
                meanInterarrivalMs,
                stdInterarrivalMs
        );
    }

    private static void requireRatio(double value, String name) {
        if (!Double.isFinite(value) || value < 0.0 || value > 1.0) {
            throw new IllegalArgumentException(name + " is outside the valid range");
        }
    }

    private static void requireNonNegativeFinite(double value, String name) {
        if (!Double.isFinite(value) || value < 0.0) {
            throw new IllegalArgumentException(name + " must be finite and nonnegative");
        }
    }
}
