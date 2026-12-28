package com.apisecurity.monitor.ml.feature;

import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

@Component
public final class HttpBehaviorFeatureExtractor {

    public Optional<HttpBehaviorFeatureVector> extract(
            String expectedClientIp,
            HttpBehaviorWindow window,
            List<RequestFeatureInput> inputs
    ) {
        requireNonBlank(expectedClientIp, "Expected client identity must not be blank");
        Objects.requireNonNull(window, "Window must not be null");
        Objects.requireNonNull(inputs, "Feature inputs must not be null");
        if (inputs.isEmpty()) {
            return Optional.empty();
        }

        Set<Long> requestIds = new HashSet<>();
        Set<String> storedPaths = new HashSet<>();
        RunningStatistics durationStatistics = new RunningStatistics();
        RunningStatistics interarrivalStatistics = new RunningStatistics();

        long clientErrorCount = 0;
        long serverErrorCount = 0;
        long notFoundCount = 0;
        long postCount = 0;
        double maximumDurationMs = 0.0;
        RequestFeatureInput previous = null;

        for (int index = 0; index < inputs.size(); index++) {
            RequestFeatureInput input = inputs.get(index);
            validateInput(input, index, expectedClientIp, window, requestIds, previous);

            storedPaths.add(input.requestPath());
            int status = input.responseStatus();
            if (status >= 400 && status <= 499) {
                clientErrorCount++;
            }
            if (status >= 500 && status <= 599) {
                serverErrorCount++;
            }
            if (status == 404) {
                notFoundCount++;
            }
            if ("POST".equals(input.httpMethod())) {
                postCount++;
            }

            double durationMs = input.durationMs().doubleValue();
            durationStatistics.add(durationMs);
            maximumDurationMs = Math.max(maximumDurationMs, durationMs);

            if (previous != null) {
                interarrivalStatistics.add(millisecondsBetween(previous.requestedAt(), input.requestedAt()));
            }
            previous = input;
        }

        long requestCount = inputs.size();
        long uniquePathCount = storedPaths.size();
        HttpBehaviorFeatureVector vector = new HttpBehaviorFeatureVector(
                requestCount,
                uniquePathCount,
                ratio(uniquePathCount, requestCount),
                ratio(clientErrorCount, requestCount),
                ratio(serverErrorCount, requestCount),
                ratio(notFoundCount, requestCount),
                ratio(postCount, requestCount),
                durationStatistics.mean(),
                maximumDurationMs,
                durationStatistics.populationStandardDeviation(),
                interarrivalStatistics.meanOrZero(),
                interarrivalStatistics.populationStandardDeviation()
        );
        return Optional.of(vector);
    }

    private void validateInput(
            RequestFeatureInput input,
            int index,
            String expectedClientIp,
            HttpBehaviorWindow window,
            Set<Long> requestIds,
            RequestFeatureInput previous
    ) {
        if (input == null) {
            throw invalid(index, "input is missing");
        }
        Long requestId = input.requestLogId();
        if (requestId == null || requestId <= 0) {
            throw invalid(index, "request identifier is invalid");
        }
        if (!requestIds.add(requestId)) {
            throw invalid(index, "request identifier is duplicated");
        }
        if (input.requestedAt() == null) {
            throw invalid(index, "timestamp is missing");
        }
        if (!window.contains(input.requestedAt())) {
            throw invalid(index, "timestamp is outside the requested window");
        }
        if (!expectedClientIp.equals(input.clientIp())) {
            throw invalid(index, "client isolation was violated");
        }
        requireInputText(input.httpMethod(), index, "HTTP method");
        requireInputText(input.requestPath(), index, "stored path");
        Integer status = input.responseStatus();
        if (status == null || status < 100 || status > 599) {
            throw invalid(index, "response status is invalid");
        }
        Long duration = input.durationMs();
        if (duration == null || duration < 0) {
            throw invalid(index, "duration is invalid");
        }
        if (previous != null) {
            int timestampOrder = input.requestedAt().compareTo(previous.requestedAt());
            if (timestampOrder < 0
                    || (timestampOrder == 0 && requestId <= previous.requestLogId())) {
                throw invalid(index, "inputs are not ordered by timestamp and request identifier");
            }
        }
    }

    private void requireInputText(String value, int index, String fieldName) {
        if (value == null || value.isBlank()) {
            throw invalid(index, fieldName + " is missing");
        }
    }

    private void requireNonBlank(String value, String message) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(message);
        }
    }

    private IllegalArgumentException invalid(int index, String reason) {
        return new IllegalArgumentException("Feature input at position " + index + " is invalid: " + reason);
    }

    private double ratio(long numerator, long denominator) {
        return (double) numerator / (double) denominator;
    }

    private double millisecondsBetween(Instant earlier, Instant later) {
        long seconds = later.getEpochSecond() - earlier.getEpochSecond();
        long nanoseconds = (long) later.getNano() - earlier.getNano();
        double milliseconds = seconds * 1_000.0 + nanoseconds / 1_000_000.0;
        if (!Double.isFinite(milliseconds) || milliseconds < 0.0) {
            throw new IllegalArgumentException("Inter-arrival time is invalid");
        }
        return milliseconds;
    }

    private static final class RunningStatistics {

        private long count;
        private double mean;
        private double sumSquaredDeviations;

        private void add(double value) {
            if (!Double.isFinite(value)) {
                throw new IllegalArgumentException("Feature input contains a non-finite numeric value");
            }
            count++;
            double delta = value - mean;
            mean += delta / count;
            double deltaAfterMeanUpdate = value - mean;
            sumSquaredDeviations += delta * deltaAfterMeanUpdate;
            if (!Double.isFinite(mean) || !Double.isFinite(sumSquaredDeviations)) {
                throw new IllegalArgumentException("Feature calculation exceeded the supported numeric range");
            }
        }

        private double mean() {
            if (count == 0) {
                throw new IllegalStateException("At least one value is required");
            }
            return mean;
        }

        private double meanOrZero() {
            return count == 0 ? 0.0 : mean;
        }

        private double populationStandardDeviation() {
            if (count == 0) {
                return 0.0;
            }
            double variance = Math.max(0.0, sumSquaredDeviations / count);
            double standardDeviation = Math.sqrt(variance);
            if (!Double.isFinite(standardDeviation)) {
                throw new IllegalArgumentException("Feature calculation exceeded the supported numeric range");
            }
            return standardDeviation;
        }
    }
}
