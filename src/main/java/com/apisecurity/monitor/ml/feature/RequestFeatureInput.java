package com.apisecurity.monitor.ml.feature;

import java.time.Instant;

public record RequestFeatureInput(
        Long requestLogId,
        Instant requestedAt,
        String clientIp,
        String httpMethod,
        String requestPath,
        Integer responseStatus,
        Long durationMs
) {
}
