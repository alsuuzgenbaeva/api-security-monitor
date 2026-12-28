package com.apisecurity.monitor.ml.feature;

import java.util.List;
import java.util.Objects;

public final class HttpBehaviorFeatureSchema {

    public static final String ID = "api-behavior-window/1.0.0";

    private static final List<Feature> FEATURES = List.of(
            new Feature("request_count", ValueType.INT64),
            new Feature("unique_path_count", ValueType.INT64),
            new Feature("unique_path_ratio", ValueType.FLOAT64),
            new Feature("client_error_ratio", ValueType.FLOAT64),
            new Feature("server_error_ratio", ValueType.FLOAT64),
            new Feature("not_found_ratio", ValueType.FLOAT64),
            new Feature("post_ratio", ValueType.FLOAT64),
            new Feature("mean_duration_ms", ValueType.FLOAT64),
            new Feature("max_duration_ms", ValueType.FLOAT64),
            new Feature("std_duration_ms", ValueType.FLOAT64),
            new Feature("mean_interarrival_ms", ValueType.FLOAT64),
            new Feature("std_interarrival_ms", ValueType.FLOAT64)
    );

    private HttpBehaviorFeatureSchema() {
    }

    public static List<Feature> features() {
        return FEATURES;
    }

    public enum ValueType {
        INT64,
        FLOAT64
    }

    public record Feature(String name, ValueType valueType) {

        public Feature {
            Objects.requireNonNull(name, "Feature name must not be null");
            Objects.requireNonNull(valueType, "Feature value type must not be null");
            if (name.isBlank()) {
                throw new IllegalArgumentException("Feature name must not be blank");
            }
        }
    }
}
