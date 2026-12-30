package com.apisecurity.monitor.ml.inference;

import java.util.Objects;

public record MlInferencePrediction(
        String modelName,
        String modelVersion,
        String featureSchema,
        double anomalyScore,
        double decisionThreshold,
        boolean anomalous
) {

    public MlInferencePrediction {
        requireNonBlank(modelName, "Model name");
        requireNonBlank(modelVersion, "Model version");
        requireNonBlank(featureSchema, "Feature schema");
        requireProbability(anomalyScore, "Anomaly score");
        requireProbability(decisionThreshold, "Decision threshold");
        if (anomalous != (anomalyScore >= decisionThreshold)) {
            throw new IllegalArgumentException("Anomaly decision is inconsistent with score and threshold");
        }
    }

    private static void requireNonBlank(String value, String name) {
        Objects.requireNonNull(value, name + " must not be null");
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
    }

    private static void requireProbability(double value, String name) {
        if (!Double.isFinite(value) || value < 0.0 || value > 1.0) {
            throw new IllegalArgumentException(name + " must be finite and within [0, 1]");
        }
    }
}
