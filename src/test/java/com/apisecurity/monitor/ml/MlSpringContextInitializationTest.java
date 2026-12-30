package com.apisecurity.monitor.ml;

import com.apisecurity.monitor.ml.detection.MlBehavioralAnomalyDetector;
import com.apisecurity.monitor.ml.detection.MlDetectionProperties;
import com.apisecurity.monitor.ml.feature.HttpBehaviorFeatureExtractor;
import com.apisecurity.monitor.ml.feature.HttpBehaviorWindowService;
import com.apisecurity.monitor.ml.inference.MlInferenceClient;
import com.apisecurity.monitor.ml.inference.MlInferenceProperties;
import com.apisecurity.monitor.requestlog.repository.ApiRequestLogRepository;
import com.apisecurity.monitor.securityevent.repository.SecurityEventRepository;
import com.apisecurity.monitor.securityevent.service.SecurityEventService;
import com.apisecurity.monitor.securityevent.service.SecurityEventWriter;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import tools.jackson.databind.ObjectMapper;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class MlSpringContextInitializationTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(RealMlBeansConfiguration.class)
            .withPropertyValues(
                    "ml.inference.service-url=http://127.0.0.1:8765",
                    "ml.inference.connect-timeout=500ms",
                    "ml.inference.response-timeout=1s",
                    "ml.detection.fixed-delay-millis=60000",
                    "ml.detection.initial-delay-millis=60000"
            );

    @ParameterizedTest(name = "ML enabled={0} initializes all production ML beans")
    @ValueSource(booleans = {false, true})
    void initializesActualMlBeansWithBothConfigurationStates(boolean enabled) {
        contextRunner.withPropertyValues(
                "ml.inference.enabled=" + enabled,
                "ml.detection.enabled=" + enabled
        ).run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).hasSingleBean(MlInferenceClient.class);
            assertThat(context).hasSingleBean(MlBehavioralAnomalyDetector.class);
            assertThat(context).hasSingleBean(HttpBehaviorFeatureExtractor.class);
            assertThat(context).hasSingleBean(HttpBehaviorWindowService.class);
            assertThat(context).hasSingleBean(SecurityEventService.class);
            assertThat(context).hasSingleBean(SecurityEventWriter.class);
            assertThat(context.getBean(MlInferenceProperties.class).isEnabled()).isEqualTo(enabled);
            assertThat(context.getBean(MlDetectionProperties.class).isEnabled()).isEqualTo(enabled);
        });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties({MlInferenceProperties.class, MlDetectionProperties.class})
    @Import({
            MlInferenceClient.class,
            MlBehavioralAnomalyDetector.class,
            HttpBehaviorFeatureExtractor.class,
            HttpBehaviorWindowService.class,
            SecurityEventService.class,
            SecurityEventWriter.class
    })
    static class RealMlBeansConfiguration {

        @Bean
        ObjectMapper objectMapper() {
            return new ObjectMapper();
        }

        @Bean
        ApiRequestLogRepository apiRequestLogRepository() {
            return mock(ApiRequestLogRepository.class);
        }

        @Bean
        SecurityEventRepository securityEventRepository() {
            return mock(SecurityEventRepository.class);
        }

        @Bean
        Clock clock() {
            return Clock.fixed(Instant.parse("2026-12-31T00:00:00Z"), ZoneOffset.UTC);
        }
    }
}
