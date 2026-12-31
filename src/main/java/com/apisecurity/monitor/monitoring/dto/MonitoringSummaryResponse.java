package com.apisecurity.monitor.monitoring.dto;

import java.time.Instant;

public record MonitoringSummaryResponse(
        long totalRequests,
        long requestsLast24Hours,
        long errorsLast24Hours,
        long totalSecurityEvents,
        long securityEventsLast24Hours,
        long totalRuleBasedEvents,
        long totalMlBehavioralAnomalies,
        long ruleBasedEventsLast24Hours,
        long mlBehavioralAnomaliesLast24Hours,
        Instant generatedAt
) {

    public MonitoringSummaryResponse(
            long totalRequests,
            long requestsLast24Hours,
            long errorsLast24Hours,
            long totalSecurityEvents,
            long securityEventsLast24Hours,
            Instant generatedAt
    ) {
        this(totalRequests, requestsLast24Hours, errorsLast24Hours,
                totalSecurityEvents, securityEventsLast24Hours,
                totalSecurityEvents, 0, securityEventsLast24Hours, 0, generatedAt);
    }
}
