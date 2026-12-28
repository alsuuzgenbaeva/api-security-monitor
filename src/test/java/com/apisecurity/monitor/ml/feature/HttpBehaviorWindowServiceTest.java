package com.apisecurity.monitor.ml.feature;

import com.apisecurity.monitor.requestlog.repository.ApiRequestLogRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class HttpBehaviorWindowServiceTest {

    private static final String CLIENT = "192.0.2.10";
    private static final Instant START = Instant.parse("2026-11-27T10:00:00Z");
    private static final HttpBehaviorWindow WINDOW = new HttpBehaviorWindow(START, START.plusSeconds(60));

    @Mock
    private ApiRequestLogRepository repository;

    private HttpBehaviorWindowService service;

    @BeforeEach
    void setUp() {
        service = new HttpBehaviorWindowService(
                repository,
                new HttpBehaviorFeatureExtractor(),
                Clock.fixed(START.plusSeconds(70), ZoneOffset.UTC)
        );
    }

    @Test
    void obtainsOnlyRequestedClientAndHalfOpenWindow() {
        when(repository.findFeatureInputsForClientWindow(CLIENT, WINDOW.start(), WINDOW.end()))
                .thenReturn(List.of(input(CLIENT, START)));

        HttpBehaviorFeatureVector vector = service.extractFinalizedWindow(CLIENT, WINDOW).orElseThrow();

        assertThat(vector.requestCount()).isEqualTo(1);
        verify(repository).findFeatureInputsForClientWindow(CLIENT, WINDOW.start(), WINDOW.end());
    }

    @Test
    void returnsExplicitNoObservationForValidEmptyWindow() {
        when(repository.findFeatureInputsForClientWindow(CLIENT, WINDOW.start(), WINDOW.end()))
                .thenReturn(List.of());

        assertThat(service.extractFinalizedWindow(CLIENT, WINDOW)).isEmpty();
    }

    @Test
    void rejectsCurrentOrIncompleteWindowBeforeQuerying() {
        HttpBehaviorWindowService incompleteService = new HttpBehaviorWindowService(
                repository,
                new HttpBehaviorFeatureExtractor(),
                Clock.fixed(START.plusSeconds(70).minusNanos(1), ZoneOffset.UTC)
        );

        assertThatThrownBy(() -> incompleteService.extractFinalizedWindow(CLIENT, WINDOW))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("finalization");
        verify(repository, never()).findFeatureInputsForClientWindow(
                CLIENT, WINDOW.start(), WINDOW.end());
    }

    @Test
    void rejectsRepositoryResultFromAnotherClientWithoutExposingIdentity() {
        when(repository.findFeatureInputsForClientWindow(CLIENT, WINDOW.start(), WINDOW.end()))
                .thenReturn(List.of(input("192.0.2.99", START)));

        assertThatThrownBy(() -> service.extractFinalizedWindow(CLIENT, WINDOW))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("client isolation")
                .hasMessageNotContaining("192.0.2.99");
    }

    @Test
    void rejectsRepositoryResultOutsideWindow() {
        when(repository.findFeatureInputsForClientWindow(CLIENT, WINDOW.start(), WINDOW.end()))
                .thenReturn(List.of(input(CLIENT, WINDOW.end())));

        assertThatThrownBy(() -> service.extractFinalizedWindow(CLIENT, WINDOW))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("outside the requested window");
    }

    private RequestFeatureInput input(String clientIp, Instant timestamp) {
        return new RequestFeatureInput(1L, timestamp, clientIp, "GET", "/stored", 200, 5L);
    }
}
