package com.apisecurity.monitor.ml.feature;

import org.junit.jupiter.api.Test;

import java.lang.reflect.RecordComponent;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class HttpBehaviorFeatureSchemaTest {

    @Test
    void exposesExactOrderedVersionedSchema() {
        assertThat(HttpBehaviorFeatureSchema.ID).isEqualTo("api-behavior-window/1.0.0");
        assertThat(HttpBehaviorFeatureSchema.features())
                .extracting(HttpBehaviorFeatureSchema.Feature::name)
                .containsExactly(
                        "request_count",
                        "unique_path_count",
                        "unique_path_ratio",
                        "client_error_ratio",
                        "server_error_ratio",
                        "not_found_ratio",
                        "post_ratio",
                        "mean_duration_ms",
                        "max_duration_ms",
                        "std_duration_ms",
                        "mean_interarrival_ms",
                        "std_interarrival_ms"
                );
        assertThat(HttpBehaviorFeatureSchema.features())
                .extracting(HttpBehaviorFeatureSchema.Feature::valueType)
                .containsExactly(
                        HttpBehaviorFeatureSchema.ValueType.INT64,
                        HttpBehaviorFeatureSchema.ValueType.INT64,
                        HttpBehaviorFeatureSchema.ValueType.FLOAT64,
                        HttpBehaviorFeatureSchema.ValueType.FLOAT64,
                        HttpBehaviorFeatureSchema.ValueType.FLOAT64,
                        HttpBehaviorFeatureSchema.ValueType.FLOAT64,
                        HttpBehaviorFeatureSchema.ValueType.FLOAT64,
                        HttpBehaviorFeatureSchema.ValueType.FLOAT64,
                        HttpBehaviorFeatureSchema.ValueType.FLOAT64,
                        HttpBehaviorFeatureSchema.ValueType.FLOAT64,
                        HttpBehaviorFeatureSchema.ValueType.FLOAT64,
                        HttpBehaviorFeatureSchema.ValueType.FLOAT64
                );
    }

    @Test
    void vectorUsesLongCountsDoubleMeasurementsAndSchemaOrder() {
        HttpBehaviorFeatureVector vector = new HttpBehaviorFeatureVector(
                3, 2, 2.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0,
                1.0 / 3.0, 20.0, 30.0, Math.sqrt(200.0 / 3.0), 1_500.0, 500.0);

        assertThat(vector.schemaId()).isEqualTo(HttpBehaviorFeatureSchema.ID);
        assertThat(vector.orderedValues()).hasSize(12);
        assertThat(vector.orderedValues().subList(0, 2)).allMatch(Long.class::isInstance);
        assertThat(vector.orderedValues().subList(2, 12)).allMatch(Double.class::isInstance);
    }

    @Test
    void predictiveVectorContainsNoForbiddenFields() {
        Set<String> forbiddenNames = Set.of(
                "clientip",
                "requestpath",
                "requestlogid",
                "requestedat",
                "scenarioid",
                "ruledecision",
                "absolutetimestamp"
        );
        List<String> componentNames = Arrays.stream(HttpBehaviorFeatureVector.class.getRecordComponents())
                .map(RecordComponent::getName)
                .map(String::toLowerCase)
                .toList();

        assertThat(componentNames).doesNotContainAnyElementsOf(forbiddenNames);
    }

    @Test
    void schemaMetadataIsImmutable() {
        assertThat(HttpBehaviorFeatureSchema.features()).isUnmodifiable();
    }
}
