package com.apisecurity.monitor.ml.detection;

import com.apisecurity.monitor.ml.feature.HttpBehaviorFeatureVector;
import com.apisecurity.monitor.ml.feature.HttpBehaviorWindow;
import com.apisecurity.monitor.ml.feature.HttpBehaviorWindowService;
import com.apisecurity.monitor.ml.inference.MlInferenceClient;
import com.apisecurity.monitor.ml.inference.MlInferencePrediction;
import com.apisecurity.monitor.ml.inference.MlInferenceProperties;
import com.apisecurity.monitor.requestlog.repository.ApiRequestLogRepository;
import com.apisecurity.monitor.securityevent.service.SecurityEventService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.PageRequest;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

@Service
public class MlBehavioralAnomalyDetector {

    private static final Logger LOGGER = LoggerFactory.getLogger(MlBehavioralAnomalyDetector.class);
    private static final long WINDOW_SECONDS = HttpBehaviorWindow.DURATION.toSeconds();

    private final ApiRequestLogRepository requestLogRepository;
    private final HttpBehaviorWindowService windowService;
    private final MlInferenceClient inferenceClient;
    private final SecurityEventService securityEventService;
    private final MlDetectionProperties properties;
    private final MlInferenceProperties inferenceProperties;
    private final Clock clock;
    private final AtomicBoolean runInProgress = new AtomicBoolean();

    public MlBehavioralAnomalyDetector(
            ApiRequestLogRepository requestLogRepository,
            HttpBehaviorWindowService windowService,
            MlInferenceClient inferenceClient,
            SecurityEventService securityEventService,
            MlDetectionProperties properties,
            MlInferenceProperties inferenceProperties,
            Clock clock
    ) {
        this.requestLogRepository = requestLogRepository;
        this.windowService = windowService;
        this.inferenceClient = inferenceClient;
        this.securityEventService = securityEventService;
        this.properties = properties;
        this.inferenceProperties = inferenceProperties;
        this.clock = clock;
    }

    @Scheduled(
            fixedDelayString = "${ml.detection.fixed-delay-millis:60000}",
            initialDelayString = "${ml.detection.initial-delay-millis:10000}"
    )
    public void processScheduledWindows() {
        if (!properties.isEnabled() || !inferenceProperties.isEnabled()
                || !runInProgress.compareAndSet(false, true)) {
            return;
        }
        try {
            processFinalizedWindows();
        } finally {
            runInProgress.set(false);
        }
    }

    /**
     * At startup and on each scheduled run, only the bounded recent lookback is
     * examined. A request that arrives late can still be included while its
     * window remains inside that lookback; older windows are intentionally not
     * rescanned. The database deduplication key makes retries and restarts safe.
     */
    void processFinalizedWindows() {
        Instant now = clock.instant();
        Instant latestFinalizedEnd = canonicalMinuteStart(now.minusSeconds(HttpBehaviorWindow.FINALIZATION_DELAY.toSeconds()));
        long deadline = System.nanoTime()
                + TimeUnit.MILLISECONDS.toNanos(properties.getMaxExecutionMillis());

        for (int offset = 0; offset < properties.getLookbackWindows(); offset++) {
            if (System.nanoTime() >= deadline) {
                LOGGER.warn("ML behavioral detection reached its execution budget; remaining windows were deferred");
                return;
            }
            Instant windowEnd = latestFinalizedEnd.minusSeconds(offset * WINDOW_SECONDS);
            HttpBehaviorWindow window = new HttpBehaviorWindow(windowEnd.minusSeconds(WINDOW_SECONDS), windowEnd);
            if (!window.isFinalizedAt(now)) {
                continue;
            }
            processWindow(window, deadline);
        }
    }

    private void processWindow(HttpBehaviorWindow window, long deadline) {
        List<String> clients = requestLogRepository.findDistinctClientIpsForWindow(
                window.start(),
                window.end(),
                PageRequest.of(0, properties.getMaxClientsPerWindow() + 1));
        int processLimit = Math.min(clients.size(), properties.getMaxClientsPerWindow());
        if (clients.size() > processLimit) {
            LOGGER.warn("ML behavioral detection client cap reached; remaining clients were deferred");
        }

        for (int index = 0; index < processLimit; index++) {
            if (System.nanoTime() >= deadline) {
                LOGGER.warn("ML behavioral detection reached its execution budget inside a window");
                return;
            }
            try {
                processClient(clients.get(index), window);
            } catch (RuntimeException processingFailure) {
                LOGGER.warn("ML behavioral detection failed for one client; remaining clients continue");
            }
        }
    }

    private void processClient(String clientIp, HttpBehaviorWindow window) {
        long requestCount = requestLogRepository.countByClientIpAndRequestedAtGreaterThanEqualAndRequestedAtLessThan(
                clientIp, window.start(), window.end());
        if (requestCount < 1 || requestCount > properties.getMaxRequestsPerClient()) {
            if (requestCount > properties.getMaxRequestsPerClient()) {
                LOGGER.warn("ML behavioral detection request cap reached for one client; client was deferred");
            }
            return;
        }

        Optional<HttpBehaviorFeatureVector> vector = windowService.extractFinalizedWindow(clientIp, window);
        if (vector.isEmpty()) {
            return;
        }
        Optional<MlInferencePrediction> prediction = inferenceClient.predict(vector.get());
        if (prediction.isEmpty() || !prediction.get().anomalous()) {
            return;
        }

        MlSecurityEventData data = MlSecurityEventData.from(clientIp, window, vector.get(), prediction.get());
        securityEventService.createMlIfAbsent(data, deduplicationKey(clientIp, window, prediction.get()));
    }

    static String deduplicationKey(String clientIp, HttpBehaviorWindow window, MlInferencePrediction prediction) {
        Objects.requireNonNull(clientIp, "Client IP must not be null");
        Objects.requireNonNull(window, "Window must not be null");
        Objects.requireNonNull(prediction, "Prediction must not be null");
        return "ML_BEHAVIORAL_ANOMALY|%s|%s|%s".formatted(
                clientIp, window.start(), prediction.modelVersion());
    }

    static Instant canonicalMinuteStart(Instant timestamp) {
        Objects.requireNonNull(timestamp, "Timestamp must not be null");
        long epochSeconds = Math.floorDiv(timestamp.getEpochSecond(), WINDOW_SECONDS) * WINDOW_SECONDS;
        return Instant.ofEpochSecond(epochSeconds);
    }
}
