package com.apisecurity.monitor.ml.detection;

import com.apisecurity.monitor.ml.feature.HttpBehaviorFeatureSchema;
import com.apisecurity.monitor.ml.inference.MlInferencePrediction;
import com.apisecurity.monitor.securityevent.model.RiskLevel;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

public record MlSecurityEventData(
        RiskLevel riskLevel,
        Instant occurredAt,
        String clientIp,
        String detectionReason,
        long observedRequestCount,
        long windowSeconds,
        Instant windowStart,
        Instant windowEnd,
        String modelName,
        String modelVersion,
        String featureSchema,
        double anomalyScore,
        double decisionThreshold,
        boolean anomalous
) {

    public MlSecurityEventData {
        Objects.requireNonNull(riskLevel, "Risk level must not be null");
        Objects.requireNonNull(occurredAt, "Occurred-at timestamp must not be null");
        requireText(clientIp, "Client IP");
        requireText(detectionReason, "Detection reason");
        if (observedRequestCount < 1 || windowSeconds < 1) {
            throw new IllegalArgumentException("ML event counts and window duration must be positive");
        }
        Objects.requireNonNull(windowStart, "Window start must not be null");
        Objects.requireNonNull(windowEnd, "Window end must not be null");
        if (!windowEnd.equals(windowStart.plusSeconds(windowSeconds))
                || !Duration.ofSeconds(windowSeconds).equals(Duration.ofSeconds(60))) {
            throw new IllegalArgumentException("ML event window must be the canonical 60-second interval");
        }
        requireText(modelName, "Model name");
        requireText(modelVersion, "Model version");
        if (!HttpBehaviorFeatureSchema.ID.equals(featureSchema)) {
            throw new IllegalArgumentException("ML event feature schema is not canonical");
        }
        if (!Double.isFinite(anomalyScore) || anomalyScore < 0.0 || anomalyScore > 1.0
                || !Double.isFinite(decisionThreshold) || decisionThreshold < 0.0 || decisionThreshold > 1.0) {
            throw new IllegalArgumentException("ML event score and threshold must be within [0, 1]");
        }
        if (!anomalous || anomalyScore < decisionThreshold) {
            throw new IllegalArgumentException("Only anomalous ML predictions may be persisted");
        }
        if (occurredAt.isBefore(windowEnd)) {
            throw new IllegalArgumentException("ML event must not occur before its finalized window end");
        }
    }

    private static void requireText(String value, String name) {
        Objects.requireNonNull(value, name + " must not be null");
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
    }

    public static MlSecurityEventData from(
            String clientIp,
            com.apisecurity.monitor.ml.feature.HttpBehaviorWindow window,
            com.apisecurity.monitor.ml.feature.HttpBehaviorFeatureVector vector,
            MlInferencePrediction prediction
    ) {
        Objects.requireNonNull(window, "Window must not be null");
        Objects.requireNonNull(vector, "Feature vector must not be null");
        Objects.requireNonNull(prediction, "Prediction must not be null");
        String reason = "ML behavioral anomaly detected by %s %s for canonical UTC window %s to %s."
                .formatted(prediction.modelName(), prediction.modelVersion(), window.start(), window.end());
        return new MlSecurityEventData(
                RiskLevel.MEDIUM,
                window.end(),
                clientIp,
                reason,
                vector.requestCount(),
                60,
                window.start(),
                window.end(),
                prediction.modelName(),
                prediction.modelVersion(),
                prediction.featureSchema(),
                prediction.anomalyScore(),
                prediction.decisionThreshold(),
                prediction.anomalous()
        );
    }
}
