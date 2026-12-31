package com.apisecurity.monitor.monitoring.service;

import com.apisecurity.monitor.monitoring.dto.MonitoringSummaryResponse;
import com.apisecurity.monitor.monitoring.dto.PagedResponse;
import com.apisecurity.monitor.monitoring.dto.RequestLogResponse;
import com.apisecurity.monitor.monitoring.dto.SecurityEventResponse;
import com.apisecurity.monitor.monitoring.dto.DetectionSource;
import com.apisecurity.monitor.requestlog.model.ApiRequestLog;
import com.apisecurity.monitor.requestlog.repository.ApiRequestLogRepository;
import com.apisecurity.monitor.securityevent.model.SecurityEvent;
import com.apisecurity.monitor.securityevent.model.SecurityEventType;
import com.apisecurity.monitor.securityevent.repository.SecurityEventRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

@Service
@Transactional(readOnly = true)
public class MonitoringQueryService {

    static final int DEFAULT_PAGE_SIZE = 20;
    static final int MAX_PAGE_SIZE = 100;
    private static final Duration RECENT_PERIOD = Duration.ofHours(24);

    private final ApiRequestLogRepository requestLogRepository;
    private final SecurityEventRepository securityEventRepository;
    private final Clock clock;

    public MonitoringQueryService(
            ApiRequestLogRepository requestLogRepository,
            SecurityEventRepository securityEventRepository,
            Clock clock
    ) {
        this.requestLogRepository = requestLogRepository;
        this.securityEventRepository = securityEventRepository;
        this.clock = clock;
    }

    public MonitoringSummaryResponse getSummary() {
        Instant generatedAt = clock.instant();
        Instant recentCutoff = generatedAt.minus(RECENT_PERIOD);
        long totalSecurityEvents = securityEventRepository.count();
        long securityEventsLast24Hours = securityEventRepository.countByOccurredAtGreaterThanEqual(recentCutoff);
        long totalMlBehavioralAnomalies = securityEventRepository.countByEventType(
                SecurityEventType.ML_BEHAVIORAL_ANOMALY);
        long mlBehavioralAnomaliesLast24Hours = securityEventRepository.countByEventTypeAndOccurredAtGreaterThanEqual(
                SecurityEventType.ML_BEHAVIORAL_ANOMALY, recentCutoff);
        return new MonitoringSummaryResponse(
                requestLogRepository.count(),
                requestLogRepository.countByRequestedAtGreaterThanEqual(recentCutoff),
                requestLogRepository.countByResponseStatusGreaterThanEqualAndRequestedAtGreaterThanEqual(
                        400, recentCutoff),
                totalSecurityEvents,
                securityEventsLast24Hours,
                totalSecurityEvents - totalMlBehavioralAnomalies,
                totalMlBehavioralAnomalies,
                securityEventsLast24Hours - mlBehavioralAnomaliesLast24Hours,
                mlBehavioralAnomaliesLast24Hours,
                generatedAt
        );
    }

    public PagedResponse<RequestLogResponse> getRequests(int page, int size) {
        Pageable pageable = recentFirstPage(page, size, "requestedAt");
        Page<RequestLogResponse> result = requestLogRepository.findAll(pageable).map(this::toResponse);
        return PagedResponse.from(result);
    }

    public PagedResponse<SecurityEventResponse> getEvents(int page, int size) {
        Pageable pageable = recentFirstPage(page, size, "occurredAt");
        Page<SecurityEventResponse> result = securityEventRepository.findAll(pageable).map(this::toResponse);
        return PagedResponse.from(result);
    }

    public PagedResponse<SecurityEventResponse> getEvents(
            int page,
            int size,
            SecurityEventType eventType,
            Instant from,
            Instant to
    ) {
        if (eventType == null && from == null && to == null) {
            return getEvents(page, size);
        }
        if (from != null && to != null && from.isAfter(to)) {
            throw new IllegalArgumentException("Event filter start must not be after its end");
        }
        Pageable pageable = recentFirstPage(page, size, "occurredAt");
        Specification<SecurityEvent> specification = (root, query, criteriaBuilder) -> {
            var predicates = new java.util.ArrayList<jakarta.persistence.criteria.Predicate>();
            if (eventType != null) {
                predicates.add(criteriaBuilder.equal(root.get("eventType"), eventType));
            }
            if (from != null) {
                predicates.add(criteriaBuilder.greaterThanOrEqualTo(root.get("occurredAt"), from));
            }
            if (to != null) {
                predicates.add(criteriaBuilder.lessThanOrEqualTo(root.get("occurredAt"), to));
            }
            return criteriaBuilder.and(predicates.toArray(jakarta.persistence.criteria.Predicate[]::new));
        };
        Page<SecurityEventResponse> result = securityEventRepository.findAll(specification, pageable)
                .map(this::toResponse);
        return PagedResponse.from(result);
    }

    private Pageable recentFirstPage(int requestedPage, int requestedSize, String timestampProperty) {
        int page = Math.max(0, requestedPage);
        int size = requestedSize < 1 ? DEFAULT_PAGE_SIZE : Math.min(requestedSize, MAX_PAGE_SIZE);
        return PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, timestampProperty));
    }

    private RequestLogResponse toResponse(ApiRequestLog log) {
        return new RequestLogResponse(
                log.getId(),
                log.getRequestedAt(),
                log.getClientIp(),
                log.getHttpMethod(),
                withoutQueryString(log.getRequestPath()),
                log.getResponseStatus(),
                log.getDurationMs()
        );
    }

    private String withoutQueryString(String path) {
        int queryStart = path.indexOf('?');
        return queryStart < 0 ? path : path.substring(0, queryStart);
    }

    private SecurityEventResponse toResponse(SecurityEvent event) {
        boolean machineLearning = event.getEventType() == SecurityEventType.ML_BEHAVIORAL_ANOMALY;
        return new SecurityEventResponse(
                event.getId(),
                event.getEventType(),
                event.getRiskLevel(),
                event.getOccurredAt(),
                event.getClientIp(),
                event.getDetectionReason(),
                event.getObservedRequestCount(),
                event.getConfiguredThreshold(),
                event.getWindowSeconds(),
                event.getObservedDistinctPathCount(),
                event.getConfiguredDistinctPathThreshold(),
                event.getObservedClientErrorCount(),
                event.getConfiguredClientErrorRatePercent(),
                machineLearning ? DetectionSource.MACHINE_LEARNING : DetectionSource.RULE_BASED,
                machineLearning ? event.getMlModelName() : null,
                machineLearning ? event.getMlModelVersion() : null,
                machineLearning ? event.getMlFeatureSchema() : null,
                machineLearning ? event.getMlAnomalyScore() : null,
                machineLearning ? event.getMlDecisionThreshold() : null,
                machineLearning ? event.getMlWindowStart() : null,
                machineLearning ? event.getMlWindowEnd() : null
        );
    }
}
