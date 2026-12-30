package com.apisecurity.monitor.ml.detection;

import com.apisecurity.monitor.ml.feature.HttpBehaviorFeatureVector;
import com.apisecurity.monitor.ml.feature.HttpBehaviorWindow;
import com.apisecurity.monitor.ml.feature.HttpBehaviorWindowService;
import com.apisecurity.monitor.ml.inference.MlInferenceClient;
import com.apisecurity.monitor.ml.inference.MlInferencePrediction;
import com.apisecurity.monitor.ml.inference.MlInferenceProperties;
import com.apisecurity.monitor.requestlog.repository.ApiRequestLogRepository;
import com.apisecurity.monitor.securityevent.service.SecurityEventService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class MlBehavioralAnomalyDetectorTest {

    private static final Instant NOW = Instant.parse("2026-12-30T10:02:15Z");
    private static final HttpBehaviorWindow WINDOW = new HttpBehaviorWindow(
            Instant.parse("2026-12-30T10:01:00Z"), Instant.parse("2026-12-30T10:02:00Z"));
    private static final HttpBehaviorFeatureVector VECTOR = new HttpBehaviorFeatureVector(
            10, 4, 0.4, 0.1, 0.0, 0.1, 0.2, 12.0, 30.0, 3.0, 100.0, 10.0);

    @Mock
    private ApiRequestLogRepository requestLogRepository;
    @Mock
    private HttpBehaviorWindowService windowService;
    @Mock
    private MlInferenceClient inferenceClient;
    @Mock
    private SecurityEventService securityEventService;

    private MlDetectionProperties properties;
    private MlInferenceProperties inferenceProperties;
    private MlBehavioralAnomalyDetector detector;

    @BeforeEach
    void setUp() {
        properties = new MlDetectionProperties();
        properties.setEnabled(true);
        inferenceProperties = new MlInferenceProperties();
        inferenceProperties.setEnabled(true);
        detector = new MlBehavioralAnomalyDetector(
                requestLogRepository,
                windowService,
                inferenceClient,
                securityEventService,
                properties,
                inferenceProperties,
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test
    void usesCanonicalHalfOpenFinalizedWindow() {
        when(requestLogRepository.findDistinctClientIpsForWindow(any(), any(), any()))
                .thenReturn(List.of());

        detector.processScheduledWindows();

        verify(requestLogRepository).findDistinctClientIpsForWindow(
                eq(WINDOW.start()), eq(WINDOW.end()), any());
        assertThat(MlBehavioralAnomalyDetector.canonicalMinuteStart(
                Instant.parse("2026-12-30T10:01:00.000001Z")))
                .isEqualTo(Instant.parse("2026-12-30T10:01:00Z"));
    }

    @Test
    void disabledConfigurationAndEmptyWindowsDoNothing() {
        properties.setEnabled(false);
        detector.processScheduledWindows();
        verifyNoProcessing();

        properties.setEnabled(true);
        inferenceProperties.setEnabled(false);
        detector.processScheduledWindows();
        verifyNoProcessing();

        inferenceProperties.setEnabled(true);
        when(requestLogRepository.findDistinctClientIpsForWindow(any(), any(), any()))
                .thenReturn(List.of());
        detector.processScheduledWindows();
        verify(windowService, never()).extractFinalizedWindow(any(), any());
    }

    @Test
    void persistsOnlyAnomalousPredictionsWithCanonicalEvidence() {
        when(requestLogRepository.findDistinctClientIpsForWindow(any(), any(), any()))
                .thenReturn(List.of("192.0.2.10"));
        when(requestLogRepository.countByClientIpAndRequestedAtGreaterThanEqualAndRequestedAtLessThan(
                "192.0.2.10", WINDOW.start(), WINDOW.end())).thenReturn(10L);
        when(windowService.extractFinalizedWindow("192.0.2.10", WINDOW)).thenReturn(Optional.of(VECTOR));
        when(inferenceClient.predict(VECTOR)).thenReturn(Optional.of(
                new MlInferencePrediction(
                        "random_forest", "phase-11.7-11.8/1.0.0",
                        "api-behavior-window/1.0.0", 0.9, 0.255, true)));

        detector.processScheduledWindows();

        ArgumentCaptor<MlSecurityEventData> data = ArgumentCaptor.forClass(MlSecurityEventData.class);
        verify(securityEventService).createMlIfAbsent(data.capture(), any());
        assertThat(data.getValue().clientIp()).isEqualTo("192.0.2.10");
        assertThat(data.getValue().windowStart()).isEqualTo(WINDOW.start());
        assertThat(data.getValue().windowEnd()).isEqualTo(WINDOW.end());
        assertThat(data.getValue().modelName()).isEqualTo("random_forest");
        assertThat(data.getValue().featureSchema()).isEqualTo("api-behavior-window/1.0.0");
        assertThat(data.getValue().anomalyScore()).isEqualTo(0.9);
        assertThat(data.getValue().decisionThreshold()).isEqualTo(0.255);
        assertThat(data.getValue().detectionReason()).doesNotContain("request body", "/api/");
    }

    @Test
    void normalAndUnavailableInferenceProduceNoSecurityEvent() {
        when(requestLogRepository.findDistinctClientIpsForWindow(any(), any(), any()))
                .thenReturn(List.of("192.0.2.10"));
        when(requestLogRepository.countByClientIpAndRequestedAtGreaterThanEqualAndRequestedAtLessThan(
                any(), any(), any())).thenReturn(10L);
        when(windowService.extractFinalizedWindow(any(), any())).thenReturn(Optional.of(VECTOR));

        when(inferenceClient.predict(VECTOR)).thenReturn(Optional.of(
                new MlInferencePrediction(
                        "random_forest", "phase-11.7-11.8/1.0.0",
                        "api-behavior-window/1.0.0", 0.1, 0.255, false)));
        detector.processScheduledWindows();
        verify(securityEventService, never()).createMlIfAbsent(any(), any());

        when(inferenceClient.predict(VECTOR)).thenReturn(Optional.empty());
        detector.processScheduledWindows();
        verify(securityEventService, never()).createMlIfAbsent(any(), any());
    }

    @Test
    void isolatesOneClientFailureAndContinuesWithTheNextClient() {
        when(requestLogRepository.findDistinctClientIpsForWindow(any(), any(), any()))
                .thenReturn(List.of("192.0.2.10", "192.0.2.11"));
        when(requestLogRepository.countByClientIpAndRequestedAtGreaterThanEqualAndRequestedAtLessThan(
                any(), any(), any())).thenReturn(10L);
        when(windowService.extractFinalizedWindow("192.0.2.10", WINDOW))
                .thenThrow(new IllegalStateException("isolated test failure"));
        when(windowService.extractFinalizedWindow("192.0.2.11", WINDOW))
                .thenReturn(Optional.of(VECTOR));
        when(inferenceClient.predict(VECTOR)).thenReturn(Optional.of(
                new MlInferencePrediction(
                        "random_forest", "phase-11.7-11.8/1.0.0",
                        "api-behavior-window/1.0.0", 0.9, 0.255, true)));

        detector.processScheduledWindows();

        verify(securityEventService).createMlIfAbsent(any(), any());
    }

    @Test
    void boundsClientProcessingPerWindow() {
        properties.setMaxClientsPerWindow(1);
        when(requestLogRepository.findDistinctClientIpsForWindow(any(), any(), any()))
                .thenReturn(List.of("192.0.2.10", "192.0.2.11"));

        detector.processScheduledWindows();

        verify(requestLogRepository).countByClientIpAndRequestedAtGreaterThanEqualAndRequestedAtLessThan(
                eq("192.0.2.10"), eq(WINDOW.start()), eq(WINDOW.end()));
        verify(requestLogRepository, never()).countByClientIpAndRequestedAtGreaterThanEqualAndRequestedAtLessThan(
                eq("192.0.2.11"), any(), any());
    }

    @Test
    void skipsOverlappingScheduledExecution() throws InterruptedException {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        when(requestLogRepository.findDistinctClientIpsForWindow(any(), any(), any()))
                .thenAnswer(invocation -> {
                    entered.countDown();
                    release.await(2, TimeUnit.SECONDS);
                    return List.of();
                });

        Thread firstRun = new Thread(detector::processScheduledWindows);
        firstRun.start();
        assertThat(entered.await(1, TimeUnit.SECONDS)).isTrue();

        detector.processScheduledWindows();
        release.countDown();
        firstRun.join(2_000);

        verify(requestLogRepository, times(2)).findDistinctClientIpsForWindow(any(), any(), any());
    }

    @Test
    void createsStableDatabaseDeduplicationKey() {
        MlInferencePrediction prediction = new MlInferencePrediction(
                "random_forest", "phase-11.7-11.8/1.0.0",
                "api-behavior-window/1.0.0", 0.9, 0.255, true);

        assertThat(MlBehavioralAnomalyDetector.deduplicationKey("192.0.2.10", WINDOW, prediction))
                .isEqualTo("ML_BEHAVIORAL_ANOMALY|192.0.2.10|2026-12-30T10:01:00Z|phase-11.7-11.8/1.0.0");
    }

    private void verifyNoProcessing() {
        verify(requestLogRepository, never()).findDistinctClientIpsForWindow(any(), any(), any());
        verify(inferenceClient, never()).predict(any());
        verify(securityEventService, never()).createMlIfAbsent(any(), any());
    }
}
