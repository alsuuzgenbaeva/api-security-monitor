package com.apisecurity.monitor.monitoring.dto;

import com.apisecurity.monitor.securityevent.model.RiskLevel;
import com.apisecurity.monitor.securityevent.model.SecurityEventType;

import java.time.Instant;

public record SecurityEventResponse(
        Long id,
        SecurityEventType eventType,
        RiskLevel riskLevel,
        Instant occurredAt,
        String clientIp,
        String detectionReason,
        long observedRequestCount,
        int configuredThreshold,
        long windowSeconds,
        Long observedDistinctPathCount,
        Integer configuredDistinctPathThreshold,
        Long observedClientErrorCount,
        Integer configuredClientErrorRatePercent,
        DetectionSource detectionSource,
        String modelName,
        String modelVersion,
        String featureSchema,
        Double anomalyScore,
        Double decisionThreshold,
        Instant windowStart,
        Instant windowEnd
) {

    public SecurityEventResponse(
            Long id,
            SecurityEventType eventType,
            RiskLevel riskLevel,
            Instant occurredAt,
            String clientIp,
            String detectionReason,
            long observedRequestCount,
            int configuredThreshold,
            long windowSeconds,
            Long observedDistinctPathCount,
            Integer configuredDistinctPathThreshold,
            Long observedClientErrorCount,
            Integer configuredClientErrorRatePercent
    ) {
        this(id, eventType, riskLevel, occurredAt, clientIp, detectionReason,
                observedRequestCount, configuredThreshold, windowSeconds,
                observedDistinctPathCount, configuredDistinctPathThreshold,
                observedClientErrorCount, configuredClientErrorRatePercent,
                eventType == SecurityEventType.ML_BEHAVIORAL_ANOMALY
                        ? DetectionSource.MACHINE_LEARNING : DetectionSource.RULE_BASED,
                null, null, null, null, null, null, null);
    }
}
