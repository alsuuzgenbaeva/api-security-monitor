package com.apisecurity.monitor.ml.feature;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.within;

class HttpBehaviorFeatureExtractorTest {

    private static final String CLIENT = "192.0.2.10";
    private static final Instant START = Instant.parse("2026-11-27T10:00:00Z");
    private static final HttpBehaviorWindow WINDOW = new HttpBehaviorWindow(START, START.plusSeconds(60));

    private final HttpBehaviorFeatureExtractor extractor = new HttpBehaviorFeatureExtractor();

    @Test
    void calculatesIndependentGoldenVector() {
        List<RequestFeatureInput> inputs = List.of(
                input(1, START, "GET", "A", 200, 10),
                input(2, START.plusSeconds(1), "POST", "A", 404, 20),
                input(3, START.plusSeconds(3), "GET", "B", 500, 30)
        );

        HttpBehaviorFeatureVector vector = extractor.extract(CLIENT, WINDOW, inputs).orElseThrow();

        assertThat(vector.requestCount()).isEqualTo(3);
        assertThat(vector.uniquePathCount()).isEqualTo(2);
        assertThat(vector.uniquePathRatio()).isCloseTo(2.0 / 3.0, within(1e-12));
        assertThat(vector.clientErrorRatio()).isCloseTo(1.0 / 3.0, within(1e-12));
        assertThat(vector.serverErrorRatio()).isCloseTo(1.0 / 3.0, within(1e-12));
        assertThat(vector.notFoundRatio()).isCloseTo(1.0 / 3.0, within(1e-12));
        assertThat(vector.postRatio()).isCloseTo(1.0 / 3.0, within(1e-12));
        assertThat(vector.meanDurationMs()).isCloseTo(20.0, within(1e-12));
        assertThat(vector.maxDurationMs()).isCloseTo(30.0, within(1e-12));
        assertThat(vector.stdDurationMs()).isCloseTo(Math.sqrt(200.0 / 3.0), within(1e-12));
        assertThat(vector.meanInterarrivalMs()).isCloseTo(1_500.0, within(1e-12));
        assertThat(vector.stdInterarrivalMs()).isCloseTo(500.0, within(1e-12));
    }

    @Test
    void calculatesSingleRequestWindow() {
        HttpBehaviorFeatureVector vector = extractor.extract(CLIENT, WINDOW, List.of(
                input(1, START, "POST", "A", 404, 17))).orElseThrow();

        assertThat(vector.requestCount()).isEqualTo(1);
        assertThat(vector.uniquePathCount()).isEqualTo(1);
        assertThat(vector.uniquePathRatio()).isEqualTo(1.0);
        assertThat(vector.clientErrorRatio()).isEqualTo(1.0);
        assertThat(vector.notFoundRatio()).isEqualTo(1.0);
        assertThat(vector.postRatio()).isEqualTo(1.0);
        assertThat(vector.meanDurationMs()).isEqualTo(17.0);
        assertThat(vector.maxDurationMs()).isEqualTo(17.0);
        assertThat(vector.stdDurationMs()).isZero();
        assertThat(vector.meanInterarrivalMs()).isZero();
        assertThat(vector.stdInterarrivalMs()).isZero();
    }

    @Test
    void twoRequestsHaveZeroInterarrivalStandardDeviation() {
        HttpBehaviorFeatureVector vector = extractor.extract(CLIENT, WINDOW, List.of(
                input(1, START, "GET", "A", 200, 1),
                input(2, START.plusMillis(250), "GET", "A", 200, 1))).orElseThrow();

        assertThat(vector.meanInterarrivalMs()).isEqualTo(250.0);
        assertThat(vector.stdInterarrivalMs()).isZero();
    }

    @Test
    void returnsExplicitEmptyResultForEmptyWindow() {
        assertThat(extractor.extract(CLIENT, WINDOW, List.of())).isEmpty();
    }

    @Test
    void countsDistinctPersistedPathsWithoutReconstruction() {
        HttpBehaviorFeatureVector vector = extractor.extract(CLIENT, WINDOW, List.of(
                input(1, START, "GET", "/api/items/{id}", 200, 1),
                input(2, START.plusSeconds(1), "GET", "/api/items/{id}", 200, 1),
                input(3, START.plusSeconds(2), "GET", "/[suspicious-path-redacted]", 404, 1)
        )).orElseThrow();

        assertThat(vector.uniquePathCount()).isEqualTo(2);
        assertThat(vector.uniquePathRatio()).isCloseTo(2.0 / 3.0, within(1e-12));
    }

    @Test
    void countsAllFourHundredsIncludingRuleExcludedStatuses() {
        List<Integer> statuses = List.of(100, 200, 301, 400, 401, 403, 404, 429, 499, 500, 599);
        List<RequestFeatureInput> inputs = java.util.stream.IntStream.range(0, statuses.size())
                .mapToObj(index -> input(
                        index + 1L,
                        START.plusSeconds(index),
                        "GET",
                        "P",
                        statuses.get(index),
                        1))
                .toList();

        HttpBehaviorFeatureVector vector = extractor.extract(CLIENT, WINDOW, inputs).orElseThrow();

        assertThat(vector.clientErrorRatio()).isCloseTo(6.0 / 11.0, within(1e-12));
        assertThat(vector.serverErrorRatio()).isCloseTo(2.0 / 11.0, within(1e-12));
        assertThat(vector.notFoundRatio()).isCloseTo(1.0 / 11.0, within(1e-12));
    }

    @Test
    void calculatesPostRatioWithoutIntegerDivision() {
        HttpBehaviorFeatureVector vector = extractor.extract(CLIENT, WINDOW, List.of(
                input(1, START, "POST", "A", 200, 1),
                input(2, START.plusSeconds(1), "GET", "A", 200, 1),
                input(3, START.plusSeconds(2), "POST", "A", 200, 1),
                input(4, START.plusSeconds(3), "PUT", "A", 200, 1)
        )).orElseThrow();

        assertThat(vector.postRatio()).isEqualTo(0.5);
    }

    @Test
    void usesPopulationStandardDeviation() {
        HttpBehaviorFeatureVector vector = extractor.extract(CLIENT, WINDOW, List.of(
                input(1, START, "GET", "A", 200, 2),
                input(2, START.plusSeconds(1), "GET", "A", 200, 4),
                input(3, START.plusSeconds(2), "GET", "A", 200, 4),
                input(4, START.plusSeconds(3), "GET", "A", 200, 4),
                input(5, START.plusSeconds(4), "GET", "A", 200, 5),
                input(6, START.plusSeconds(5), "GET", "A", 200, 5),
                input(7, START.plusSeconds(6), "GET", "A", 200, 7),
                input(8, START.plusSeconds(7), "GET", "A", 200, 9)
        )).orElseThrow();

        assertThat(vector.meanDurationMs()).isEqualTo(5.0);
        assertThat(vector.stdDurationMs()).isEqualTo(2.0);
    }

    @Test
    void preservesSubMillisecondTimestampGaps() {
        HttpBehaviorFeatureVector vector = extractor.extract(CLIENT, WINDOW, List.of(
                input(1, START, "GET", "A", 200, 1),
                input(2, START.plusNanos(250_000), "GET", "A", 200, 1),
                input(3, START.plusNanos(1_000_000), "GET", "A", 200, 1)
        )).orElseThrow();

        assertThat(vector.meanInterarrivalMs()).isCloseTo(0.5, within(1e-12));
        assertThat(vector.stdInterarrivalMs()).isCloseTo(0.25, within(1e-12));
    }

    @Test
    void equalTimestampsProduceZeroGapAndUseIdTieOrder() {
        HttpBehaviorFeatureVector vector = extractor.extract(CLIENT, WINDOW, List.of(
                input(1, START, "GET", "A", 200, 1),
                input(2, START, "GET", "A", 200, 1)
        )).orElseThrow();

        assertThat(vector.meanInterarrivalMs()).isZero();
        assertThat(vector.stdInterarrivalMs()).isZero();
    }

    @Test
    void acceptsWindowStartAndRejectsWindowEnd() {
        assertThat(extractor.extract(CLIENT, WINDOW, List.of(
                input(1, START, "GET", "A", 200, 1)))).isPresent();

        assertThatThrownBy(() -> extractor.extract(CLIENT, WINDOW, List.of(
                input(1, WINDOW.end(), "GET", "A", 200, 1))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("outside the requested window");
    }

    @Test
    void rejectsDuplicateIdsAndUnorderedInputs() {
        assertThatThrownBy(() -> extractor.extract(CLIENT, WINDOW, List.of(
                input(1, START, "GET", "A", 200, 1),
                input(1, START.plusSeconds(1), "GET", "A", 200, 1))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("duplicated");

        assertThatThrownBy(() -> extractor.extract(CLIENT, WINDOW, List.of(
                input(2, START.plusSeconds(1), "GET", "A", 200, 1),
                input(1, START, "GET", "A", 200, 1))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not ordered");
    }

    @Test
    void rejectsInvalidRequiredFieldsStatusDurationAndClientMixing() {
        assertInvalid(input(1, START, null, "A", 200, 1), "HTTP method");
        assertInvalid(input(1, START, "GET", null, 200, 1), "stored path");
        assertInvalid(input(1, START, "GET", "A", 99, 1), "response status");
        assertInvalid(input(1, START, "GET", "A", 200, -1), "duration");

        RequestFeatureInput otherClient = new RequestFeatureInput(
                1L, START, "192.0.2.99", "GET", "A", 200, 1L);
        assertThatThrownBy(() -> extractor.extract(CLIENT, WINDOW, List.of(otherClient)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("client isolation")
                .hasMessageNotContaining("192.0.2.99");
    }

    @Test
    void rejectsDescendingIdsForEqualTimestamps() {
        assertThatThrownBy(() -> extractor.extract(CLIENT, WINDOW, List.of(
                input(2, START, "GET", "A", 200, 1),
                input(1, START, "GET", "A", 200, 1))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not ordered");
    }

    private void assertInvalid(RequestFeatureInput input, String reason) {
        assertThatThrownBy(() -> extractor.extract(CLIENT, WINDOW, List.of(input)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining(reason);
    }

    private RequestFeatureInput input(
            long id,
            Instant timestamp,
            String method,
            String path,
            int status,
            long duration
    ) {
        return new RequestFeatureInput(id, timestamp, CLIENT, method, path, status, duration);
    }
}
