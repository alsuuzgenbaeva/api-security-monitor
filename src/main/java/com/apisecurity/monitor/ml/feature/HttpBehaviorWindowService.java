package com.apisecurity.monitor.ml.feature;

import com.apisecurity.monitor.requestlog.repository.ApiRequestLogRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

@Service
public class HttpBehaviorWindowService {

    private final ApiRequestLogRepository requestLogRepository;
    private final HttpBehaviorFeatureExtractor featureExtractor;
    private final Clock clock;

    public HttpBehaviorWindowService(
            ApiRequestLogRepository requestLogRepository,
            HttpBehaviorFeatureExtractor featureExtractor,
            Clock clock
    ) {
        this.requestLogRepository = requestLogRepository;
        this.featureExtractor = featureExtractor;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public Optional<HttpBehaviorFeatureVector> extractFinalizedWindow(
            String clientIp,
            HttpBehaviorWindow window
    ) {
        if (clientIp == null || clientIp.isBlank()) {
            throw new IllegalArgumentException("Client identity must not be blank");
        }
        Objects.requireNonNull(window, "Window must not be null");
        if (!window.isFinalized(clock)) {
            throw new IllegalStateException("Window has not reached its finalization time");
        }

        List<RequestFeatureInput> inputs = requestLogRepository.findFeatureInputsForClientWindow(
                clientIp, window.start(), window.end());
        return featureExtractor.extract(clientIp, window, inputs);
    }
}
