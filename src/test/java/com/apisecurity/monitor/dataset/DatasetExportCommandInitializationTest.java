package com.apisecurity.monitor.dataset;

import com.apisecurity.monitor.ml.feature.HttpBehaviorFeatureExtractor;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class DatasetExportCommandInitializationTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(ExporterInitializationConfiguration.class)
            .withPropertyValues(
                    "dataset.export.enabled=true",
                    "dataset.export.metadata-directory=target/test-dataset-metadata",
                    "dataset.export.output-directory=target/test-dataset-output"
            );

    @Test
    void exporterInitializesWithTheSpringBootFourJacksonMapper() {
        contextRunner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).hasSingleBean(DatasetExportCommand.class);
            assertThat(context).hasSingleBean(ObjectMapper.class);
        });
    }

    @Configuration(proxyBeanMethods = false)
    @Import(DatasetExportCommand.class)
    static class ExporterInitializationConfiguration {

        @Bean
        ObjectMapper objectMapper() {
            return new ObjectMapper();
        }

        @Bean
        JdbcTemplate jdbcTemplate() {
            return mock(JdbcTemplate.class);
        }

        @Bean
        HttpBehaviorFeatureExtractor httpBehaviorFeatureExtractor() {
            return new HttpBehaviorFeatureExtractor();
        }

    }
}
