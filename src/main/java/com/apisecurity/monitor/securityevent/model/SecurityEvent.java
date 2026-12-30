package com.apisecurity.monitor.securityevent.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import com.apisecurity.monitor.ml.detection.MlSecurityEventData;

import java.time.Instant;

@Entity
@Table(
        name = "security_event",
        indexes = {
                @Index(name = "idx_security_event_occurred_at", columnList = "occurred_at"),
                @Index(name = "idx_security_event_type_occurred_at", columnList = "event_type, occurred_at"),
                @Index(name = "idx_security_event_client_ip_occurred_at", columnList = "client_ip, occurred_at")
        },
        uniqueConstraints = @UniqueConstraint(
                name = "uk_security_event_deduplication_key",
                columnNames = "deduplication_key"
        )
)
public class SecurityEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(name = "event_type", nullable = false, length = 64)
    private SecurityEventType eventType;

    @Enumerated(EnumType.STRING)
    @Column(name = "risk_level", nullable = false, length = 16)
    private RiskLevel riskLevel;

    @Column(name = "occurred_at", nullable = false)
    private Instant occurredAt;

    @Column(name = "client_ip", nullable = false, length = 45)
    private String clientIp;

    @Column(name = "detection_reason", nullable = false, length = 1000)
    private String detectionReason;

    @Column(name = "source_request_log_id")
    private Long sourceRequestLogId;

    @Column(name = "observed_request_count", nullable = false)
    private long observedRequestCount;

    @Column(name = "configured_threshold", nullable = false)
    private int configuredThreshold;

    @Column(name = "window_seconds", nullable = false)
    private long windowSeconds;

    @Column(name = "observed_distinct_path_count")
    private Long observedDistinctPathCount;

    @Column(name = "configured_distinct_path_threshold")
    private Integer configuredDistinctPathThreshold;

    @Column(name = "observed_client_error_count")
    private Long observedClientErrorCount;

    @Column(name = "configured_client_error_rate_percent")
    private Integer configuredClientErrorRatePercent;

    @Column(name = "deduplication_key", nullable = false, length = 160)
    private String deduplicationKey;

    @Column(name = "ml_window_start")
    private Instant mlWindowStart;

    @Column(name = "ml_window_end")
    private Instant mlWindowEnd;

    @Column(name = "ml_model_name", length = 64)
    private String mlModelName;

    @Column(name = "ml_model_version", length = 128)
    private String mlModelVersion;

    @Column(name = "ml_feature_schema", length = 128)
    private String mlFeatureSchema;

    @Column(name = "ml_anomaly_score")
    private Double mlAnomalyScore;

    @Column(name = "ml_decision_threshold")
    private Double mlDecisionThreshold;

    protected SecurityEvent() {
    }

    public SecurityEvent(SecurityEventData data, String deduplicationKey) {
        this.eventType = data.eventType();
        this.riskLevel = data.riskLevel();
        this.occurredAt = data.occurredAt();
        this.clientIp = data.clientIp();
        this.detectionReason = data.detectionReason();
        this.sourceRequestLogId = data.sourceRequestLogId();
        this.observedRequestCount = data.observedRequestCount();
        this.configuredThreshold = data.configuredThreshold();
        this.windowSeconds = data.windowSeconds();
        this.observedDistinctPathCount = data.observedDistinctPathCount();
        this.configuredDistinctPathThreshold = data.configuredDistinctPathThreshold();
        this.observedClientErrorCount = data.observedClientErrorCount();
        this.configuredClientErrorRatePercent = data.configuredClientErrorRatePercent();
        this.deduplicationKey = deduplicationKey;
    }

    public SecurityEvent(MlSecurityEventData data, String deduplicationKey) {
        this.eventType = SecurityEventType.ML_BEHAVIORAL_ANOMALY;
        this.riskLevel = data.riskLevel();
        this.occurredAt = data.occurredAt();
        this.clientIp = data.clientIp();
        this.detectionReason = data.detectionReason();
        this.sourceRequestLogId = null;
        this.observedRequestCount = data.observedRequestCount();
        this.configuredThreshold = 0;
        this.windowSeconds = data.windowSeconds();
        this.observedDistinctPathCount = null;
        this.configuredDistinctPathThreshold = null;
        this.observedClientErrorCount = null;
        this.configuredClientErrorRatePercent = null;
        this.deduplicationKey = deduplicationKey;
        this.mlWindowStart = data.windowStart();
        this.mlWindowEnd = data.windowEnd();
        this.mlModelName = data.modelName();
        this.mlModelVersion = data.modelVersion();
        this.mlFeatureSchema = data.featureSchema();
        this.mlAnomalyScore = data.anomalyScore();
        this.mlDecisionThreshold = data.decisionThreshold();
    }

    public Long getId() {
        return id;
    }

    public SecurityEventType getEventType() {
        return eventType;
    }

    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }

    public String getClientIp() {
        return clientIp;
    }

    public String getDetectionReason() {
        return detectionReason;
    }

    public Long getSourceRequestLogId() {
        return sourceRequestLogId;
    }

    public long getObservedRequestCount() {
        return observedRequestCount;
    }

    public int getConfiguredThreshold() {
        return configuredThreshold;
    }

    public long getWindowSeconds() {
        return windowSeconds;
    }

    public Long getObservedDistinctPathCount() {
        return observedDistinctPathCount;
    }

    public Integer getConfiguredDistinctPathThreshold() {
        return configuredDistinctPathThreshold;
    }

    public Long getObservedClientErrorCount() {
        return observedClientErrorCount;
    }

    public Integer getConfiguredClientErrorRatePercent() {
        return configuredClientErrorRatePercent;
    }

    public String getDeduplicationKey() {
        return deduplicationKey;
    }

    public Instant getMlWindowStart() {
        return mlWindowStart;
    }

    public Instant getMlWindowEnd() {
        return mlWindowEnd;
    }

    public String getMlModelName() {
        return mlModelName;
    }

    public String getMlModelVersion() {
        return mlModelVersion;
    }

    public String getMlFeatureSchema() {
        return mlFeatureSchema;
    }

    public Double getMlAnomalyScore() {
        return mlAnomalyScore;
    }

    public Double getMlDecisionThreshold() {
        return mlDecisionThreshold;
    }
}
